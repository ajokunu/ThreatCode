"""The derived-fact table: the contract between normalizer, rules and analysis.

The table is checked against itself, against the classes of the model, against
the vendored CloudFormation schemas and against the fact registry. Terraform
readings have no vendored schema to be checked against; the tests pin that the
table says so and cites the provider page for each.
"""

from __future__ import annotations

import dataclasses
import json
import re
from datetime import date

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tests.test_iam.test_roles_alternatives import fact as role_fact
from tests.test_iam.test_roles_alternatives import trust_of
from tests.test_iam.test_roles_support import cfn_role
from threatcode.agentcore import model, normalize, snapshots, tc_facts, validators
from threatcode.agentcore.model import Kind, TriState
from threatcode.agentcore.tc_facts import (
    ALL_FACTS,
    FACTS,
    FALSE,
    OTHER_FACTS,
    TRUE,
    Carrier,
    CredentialShape,
    DerivedFact,
    Deriver,
    Dialect,
    EnvValue,
    FactType,
    PropertyState,
    Reading,
)
from threatcode.iam import roles

AC = "AWS::BedrockAgentCore::"

# The facts each kind carries. This is the list the normalizer has to produce.
EXPECTED: dict[Kind, set[str]] = {
    Kind.RUNTIME: {
        "inbound_auth",
        "jwt_issuer_only",
        "network_mode",
        "has_literal_secret_env",
        "execution_role",
    },
    Kind.HARNESS: {
        "inbound_auth",
        "jwt_issuer_only",
        "network_mode",
        "has_literal_secret_env",
        "execution_role",
    },
    Kind.RUNTIME_ENDPOINT: {"runtime"},
    Kind.GATEWAY: {
        "inbound_auth",
        "jwt_issuer_only",
        "policy_engine_mode",
        "policy_engine",
        "debug_exceptions",
        "uses_customer_managed_key",
        "execution_role",
    },
    Kind.GATEWAY_TARGET: {
        "target_kind",
        "credential_provider_type",
        "gateway",
        "lambda_function",
        "runtime",
    },
    Kind.CODE_INTERPRETER: {"network_mode", "has_execution_role", "execution_role"},
    Kind.BROWSER: {"network_mode", "has_execution_role", "execution_role"},
    Kind.MEMORY: {"uses_customer_managed_key", "execution_role"},
    Kind.POLICY_ENGINE: {"uses_customer_managed_key"},
    Kind.POLICY: {
        "enforcement_mode",
        "ignores_validation_findings",
        "permits_everything",
        "policy_engine",
    },
    Kind.RESOURCE_POLICY: {"attached_to", "attached_to_inbound_auth", "allows_any_principal"},
    Kind.WORKLOAD_IDENTITY: set(),
    Kind.OAUTH2_CREDENTIAL_PROVIDER: set(),
    Kind.API_KEY_CREDENTIAL_PROVIDER: set(),
    Kind.OTHER: set(),
}
EXPECTED_ROLE_FACTS = {
    "is_agentcore_execution_role",
    "trust_has_source_condition",
    "grants_all_agentcore_actions",
    "allows_user_id_token",
    "attaches_full_access_policy",
    "shared_by_agentcore_resources",
}
# Facts other modules define and write under the same key
EXPECTED_OTHER_FACTS = {"grants_all_actions", "trust_allows_anyone", "normalization_problem"}


def _tampered(monkeypatch: pytest.MonkeyPatch, name: str, change: dict[str, object]) -> None:
    """Replace one entry of the table for the length of a test."""

    def changed(table: tuple[DerivedFact, ...]) -> tuple[DerivedFact, ...]:
        return tuple(
            dataclasses.replace(item, **change) if item.name == name else item for item in table
        )

    model_facts, other_facts = changed(FACTS), changed(OTHER_FACTS)
    assert (model_facts, other_facts) != (FACTS, OTHER_FACTS), name
    monkeypatch.setattr(tc_facts, "FACTS", model_facts)
    monkeypatch.setattr(tc_facts, "OTHER_FACTS", other_facts)
    monkeypatch.setattr(tc_facts, "ALL_FACTS", (*model_facts, *other_facts))
    monkeypatch.setattr(
        tc_facts, "_BY_NAME", {item.name: item for item in (*model_facts, *other_facts)}
    )


def _with_first_reading(item: DerivedFact, **change: object) -> dict[str, object]:
    first = item.derivations[0]
    readings = (dataclasses.replace(first.readings[0], **change), *first.readings[1:])
    changed = dataclasses.replace(first, readings=readings)
    return {"derivations": (changed, *item.derivations[1:])}


class TestTheTableIsSound:
    def test_the_table_agrees_with_itself_and_with_the_model(self) -> None:
        assert tc_facts.check_fact_table() == []

    def test_every_cloudformation_path_and_literal_is_in_the_vendored_schemas(self) -> None:
        rows = tc_facts.schema_rows()
        assert len(rows) > 100
        assert validators.check_schema_rows(rows) == []

    def test_every_fact_cites_verified_facts_of_the_registry(self) -> None:
        assert validators.check_citations(tc_facts.citations()) == []
        assert len(tc_facts.citations()) == len(FACTS)

    def test_the_facts_each_kind_carries(self) -> None:
        for kind in Kind:
            carried = {item.name for item in tc_facts.facts_of_kind(kind)}
            assert carried == EXPECTED[kind] | {"kind"}, kind
        assert {item.name for item in tc_facts.role_facts()} == EXPECTED_ROLE_FACTS
        every = set().union(*EXPECTED.values()) | EXPECTED_ROLE_FACTS | {"kind"}
        assert {item.name for item in FACTS} == every
        assert tc_facts.FACT_NAMES == every | EXPECTED_OTHER_FACTS

    def test_a_fact_is_found_by_its_name_or_its_key(self) -> None:
        entry = tc_facts.fact("inbound_auth")
        assert tc_facts.fact("_tc.inbound_auth") is entry
        assert entry.key == "_tc.inbound_auth"
        with pytest.raises(KeyError):
            tc_facts.fact("_tc.no_such_fact")

    def test_every_name_is_a_plain_key_without_dots(self) -> None:
        for item in ALL_FACTS:
            assert re.fullmatch(r"[a-z][a-z0-9_]*", item.name), item.name

    def test_kind_is_carried_by_every_kind_and_is_never_unknown(self) -> None:
        kind = tc_facts.fact("kind")
        assert set(kind.kinds) == set(Kind)
        assert kind.values == tuple(k.value for k in Kind)
        assert kind.unknown.startswith("Never unknown")

    def test_role_facts_are_derived_from_the_graph_and_gated(self) -> None:
        for item in tc_facts.role_facts():
            assert item.carrier is Carrier.IAM_ROLE
            assert item.deriver is Deriver.GRAPH
            assert item.type is FactType.TRI_STATE
            assert item.kinds == ()


class TestTamperedTablesAreCaught:
    def test_a_property_path_the_schema_does_not_have(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        item = tc_facts.fact("policy_engine_mode")
        _tampered(monkeypatch, item.name, _with_first_reading(item, path="PolicyEngine.Mode"))
        problems = validators.check_schema_rows(tc_facts.schema_rows())
        assert problems and all("PolicyEngine.Mode" in problem for problem in problems)
        assert "no such property path" in problems[0]

    def test_a_literal_the_schema_does_not_allow(self, monkeypatch: pytest.MonkeyPatch) -> None:
        item = tc_facts.fact("policy_engine_mode")
        change = _with_first_reading(item, values=(("ENFORCED", "enforce"),))
        _tampered(monkeypatch, item.name, change)
        assert validators.check_schema_rows(tc_facts.schema_rows()) == [
            f"_tc.policy_engine_mode ({AC}Gateway): {AC}Gateway PolicyEngineConfiguration.Mode: "
            "'ENFORCED' is not one of LOG_ONLY, ENFORCE"
        ]

    def test_a_value_the_fact_cannot_hold(self, monkeypatch: pytest.MonkeyPatch) -> None:
        item = tc_facts.fact("policy_engine_mode")
        change = _with_first_reading(item, values=(("ENFORCE", "enforcing"),))
        _tampered(monkeypatch, item.name, change)
        assert any("gives enforcing" in problem for problem in tc_facts.check_fact_table())

    def test_a_dropped_or_superseded_citation(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _tampered(monkeypatch, "network_mode", {"facts": ("research.unit42.sandbox-dns",)})
        (problem,) = validators.check_citations(tc_facts.citations())
        assert problem.startswith("_tc.network_mode: cites research.unit42.sandbox-dns")

    def test_a_fact_the_model_does_not_carry(self, monkeypatch: pytest.MonkeyPatch) -> None:
        item = tc_facts.fact("debug_exceptions")
        _tampered(monkeypatch, item.name, {"name": "debug_errors"})
        problems = tc_facts.check_fact_table()
        assert "model.Gateway.debug_exceptions is not a fact of the table for it" in problems
        assert "_tc.debug_errors has no field in model.Gateway" in problems

    def test_a_type_that_differs_from_the_model(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _tampered(monkeypatch, "debug_exceptions", {"type": FactType.REFERENCE})
        assert any(
            problem.startswith("_tc.debug_exceptions is reference in the table and tri-state")
            for problem in tc_facts.check_fact_table()
        )

    def test_an_enum_value_the_model_lacks(self, monkeypatch: pytest.MonkeyPatch) -> None:
        item = tc_facts.fact("network_mode")
        _tampered(monkeypatch, item.name, {"values": (*item.values, "isolated")})
        assert any(
            "_tc.network_mode and its enum" in problem and "isolated" in problem
            for problem in tc_facts.check_fact_table()
        )

    def test_a_terraform_reading_without_a_provider_page(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        item = tc_facts.fact("debug_exceptions")
        stripped = dataclasses.replace(item.derivations[0], terraform_pages=())
        _tampered(monkeypatch, item.name, {"derivations": (stripped,)})
        assert tc_facts.check_fact_table() == [
            "_tc.debug_exceptions (gateway): Terraform readings cite no provider documentation page"
        ]

    def test_a_reading_on_the_type_of_another_kind(self, monkeypatch: pytest.MonkeyPatch) -> None:
        item = tc_facts.fact("debug_exceptions")
        change = _with_first_reading(item, type_name=f"{AC}GatewayTarget")
        _tampered(monkeypatch, item.name, change)
        assert any(
            "is not the cloudformation type of the kind" in problem
            for problem in tc_facts.check_fact_table()
        )


class TestReadings:
    def test_only_cloudformation_readings_are_machine_checked(self) -> None:
        cloudformation = terraform = 0
        for item in ALL_FACTS:
            for derivation in item.derivations:
                for reading in derivation.readings:
                    if reading.dialect is Dialect.CLOUDFORMATION:
                        cloudformation += 1
                        assert reading.machine_checked
                        assert reading.computed is None
                    else:
                        terraform += 1
                        assert not reading.machine_checked
        assert cloudformation > 80 and terraform > 80
        assert len(tc_facts.terraform_readings()) == terraform

    def test_every_terraform_reading_cites_a_provider_page_of_the_pinned_release(self) -> None:
        for item, derivation, reading in tc_facts.terraform_readings():
            assert derivation.terraform_pages, item.name
            for page in derivation.terraform_pages:
                assert "/terraform-provider-aws/blob/v6.73.0/website/docs/r/" in page
            assert re.fullmatch(r"[a-z0-9_]+(\.([a-z0-9_]+|\*))*", reading.path), reading.path
            assert reading.type_name.startswith("aws_")

    def test_terraform_names_are_the_cloudformation_names_in_snake_case(self) -> None:
        """A guard against a typing error in a Terraform path: the two dialects name the
        same things, and where they differ the difference is listed here."""

        def snake(path: str) -> str:
            return ".".join(
                re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", part).lower() for part in path.split(".")
            )

        differ = {
            # CloudFormation path -> Terraform path, where it is not the snake case
            "AuthorizerConfiguration.CustomJWTAuthorizer": (
                "authorizer_configuration.custom_jwt_authorizer"
            ),
            "CredentialProviderConfigurations": "credential_provider_configuration",
            "TargetConfiguration.Mcp.OpenApiSchema": "target_configuration.mcp.open_api_schema",
            "TargetConfiguration.Mcp.McpServer": "target_configuration.mcp.mcp_server",
            "Environment.AgentCoreRuntimeEnvironment.NetworkConfiguration.NetworkMode": (
                "environment.agentcore_runtime_environment.network_configuration.network_mode"
            ),
        }
        # what provider 6.73.0 documents no counterpart for
        cloudformation_only = {
            "TargetConfiguration.Http.Connector",
            "Definition.Policy.Statement",
        }
        for item in FACTS:
            for derivation in item.derivations:
                if derivation.kind is None or item.name in (
                    "jwt_issuer_only",
                    "credential_provider_type",
                ):
                    continue  # several properties per side; pinned in their own tests
                cloudformation = [r.path for r in derivation.of(Dialect.CLOUDFORMATION)]
                terraform = {r.path for r in derivation.of(Dialect.TERRAFORM)}
                for path in cloudformation:
                    wanted = differ.get(path, snake(path))
                    if path in cloudformation_only:
                        assert wanted not in terraform, (item.name, path)
                    elif not derivation.terraform_gap:
                        assert wanted in terraform, (item.name, path, sorted(terraform))

    def test_is_it_set_facts_count_a_computed_terraform_value_as_set(self) -> None:
        for name in ("has_execution_role", "uses_customer_managed_key"):
            for derivation in tc_facts.fact(name).derivations:
                (cloudformation,) = derivation.of(Dialect.CLOUDFORMATION)
                (terraform,) = derivation.of(Dialect.TERRAFORM)
                assert (cloudformation.present, cloudformation.absent) == (TRUE, FALSE)
                assert (terraform.present, terraform.absent, terraform.computed) == (
                    TRUE,
                    FALSE,
                    TRUE,
                )

    def test_no_other_fact_is_decided_by_a_computed_value(self) -> None:
        for item, _, reading in tc_facts.terraform_readings():
            if item.name not in ("has_execution_role", "uses_customer_managed_key"):
                assert reading.computed is None, item.name

    def test_reference_facts_read_one_property_per_dialect_and_map_nothing(self) -> None:
        references = [item for item in FACTS if item.type is FactType.REFERENCE]
        assert {item.name for item in references} == {
            "execution_role",
            "policy_engine",
            "gateway",
            "lambda_function",
            "runtime",
            "attached_to",
        }
        for item in references:
            assert "no rule conditions on a reference fact" in item.unknown
            for derivation in item.derivations:
                assert len(derivation.of(Dialect.CLOUDFORMATION)) == 1
                assert len(derivation.of(Dialect.TERRAFORM)) == 1
                assert all(reading.fact_values == () for reading in derivation.readings)


class TestWhatTheDerivationsRestOn:
    def test_gateway_inbound_auth_maps_every_authorizer_type_of_the_schema(self) -> None:
        derivation = tc_facts.fact("inbound_auth").derivation(Kind.GATEWAY)
        (reading,) = derivation.of(Dialect.CLOUDFORMATION)
        assert dict(reading.values) == {
            "CUSTOM_JWT": "custom_jwt",
            "AWS_IAM": "aws_iam",
            "NONE": "none",
            "AUTHENTICATE_ONLY": "authenticate_only",
        }
        assert set(dict(reading.values)) == set(
            snapshots.enum_values(f"{AC}Gateway", "AuthorizerType") or ()
        )
        assert "AuthorizerType" in snapshots.required_properties(f"{AC}Gateway")

    @pytest.mark.parametrize("kind", [Kind.RUNTIME, Kind.HARNESS])
    def test_runtime_inbound_auth_follows_from_the_jwt_authorizer_alone(self, kind: Kind) -> None:
        type_name = model.resource_type(kind).cloudformation
        assert not snapshots.has_property(type_name, "AuthorizerType")
        assert "AuthorizerConfiguration" not in snapshots.required_properties(type_name)
        readings = tc_facts.fact("inbound_auth").derivation(kind).of(Dialect.CLOUDFORMATION)
        assert [(r.path, r.present, r.absent) for r in readings] == [
            ("AuthorizerConfiguration.CustomJWTAuthorizer", "custom_jwt", None),
            ("AuthorizerConfiguration", None, "aws_iam"),
        ]

    def test_every_enum_reading_maps_every_value_of_the_schema(self) -> None:
        """A schema value the table forgot would silently read as unknown."""
        for item in FACTS:
            for derivation in item.derivations:
                for reading in derivation.of(Dialect.CLOUDFORMATION):
                    allowed = snapshots.enum_values(reading.type_name, reading.path)
                    if reading.values and allowed is not None:
                        assert {literal for literal, _ in reading.values} == set(allowed), (
                            item.name,
                            reading.path,
                        )

    def test_target_kind_covers_every_member_of_the_schema(self) -> None:
        raw = snapshots.read_snapshot_file("cloudformation/aws-bedrockagentcore-gatewaytarget.json")
        definitions = json.loads(raw)["definitions"]

        def members(definition: dict[str, object]) -> list[tuple[str, dict[str, str]]]:
            found = []
            branches = definition["oneOf"]
            assert isinstance(branches, list)
            for branch in branches:
                ((name, schema),) = branch["properties"].items()
                found.append((name, schema))
            return found

        in_schema = set()
        for family, schema in members(definitions["TargetConfiguration"]):
            for member, _ in members(definitions[schema["$ref"].rsplit("/", 1)[-1]]):
                in_schema.add(f"TargetConfiguration.{family}.{member}")
        derivation = tc_facts.fact("target_kind").derivation(Kind.GATEWAY_TARGET)
        in_table = {reading.path for reading in derivation.of(Dialect.CLOUDFORMATION)}
        assert in_table == in_schema
        assert len(in_schema) == 11
        values = [reading.present for reading in derivation.of(Dialect.CLOUDFORMATION)]
        assert sorted(values) == sorted(tc_facts.fact("target_kind").values)
        # Terraform documents every member but an http connector
        terraform = {reading.present for reading in derivation.of(Dialect.TERRAFORM)}
        assert set(values) - terraform == {"http_connector"}

    def test_a_terraform_policy_has_no_enforcement_mode(self) -> None:
        (derivation,) = tc_facts.fact("enforcement_mode").derivations
        assert derivation.of(Dialect.TERRAFORM) == ()
        assert "tf.policy.no-enforcement-mode" in derivation.terraform_gap
        (reading,) = derivation.of(Dialect.CLOUDFORMATION)
        info = snapshots.property_info(f"{AC}Policy", "EnforcementMode")
        assert info is not None and info.default == "ACTIVE"
        assert reading.absent == "active"
        # it is the only derivation of a parser fact that has no Terraform side
        gaps = [(item.name, d.kind) for item in FACTS for d in item.derivations if d.terraform_gap]
        assert gaps == [("enforcement_mode", Kind.POLICY)]

    def test_a_network_mode_that_is_not_set_is_unknown(self) -> None:
        for derivation in tc_facts.fact("network_mode").derivations:
            for reading in derivation.readings:
                assert reading.absent is None and reading.present is None
        # CloudFormation lets a runtime leave the network configuration out
        assert "NetworkConfiguration" not in snapshots.required_properties(f"{AC}Runtime")

    def test_a_memory_has_no_authorizer_so_sigv4_is_its_only_inbound_auth(self) -> None:
        """What ``attached_to_inbound_auth`` says of a resource policy on a memory."""
        for name in ("AuthorizerConfiguration", "AuthorizerType"):
            assert not snapshots.has_property(f"{AC}Memory", name)
        (derivation,) = tc_facts.fact("attached_to_inbound_auth").derivations
        assert "aws_iam when it is a memory" in derivation.rule
        assert tc_facts.fact("attached_to_inbound_auth").deriver is Deriver.GRAPH

    def test_the_execution_role_is_read_from_the_property_each_kind_has(self) -> None:
        paths = {
            derivation.kind: derivation.of(Dialect.CLOUDFORMATION)[0].path
            for derivation in tc_facts.fact("execution_role").derivations
        }
        assert paths == {
            Kind.RUNTIME: "RoleArn",
            Kind.GATEWAY: "RoleArn",
            Kind.HARNESS: "ExecutionRoleArn",
            Kind.CODE_INTERPRETER: "ExecutionRoleArn",
            Kind.BROWSER: "ExecutionRoleArn",
            Kind.MEMORY: "MemoryExecutionRoleArn",
        }
        assert set(paths) == set(model.EXECUTION_ROLE_KINDS)
        assert set(tc_facts.fact("has_execution_role").kinds) == set(model.OPTIONAL_ROLE_KINDS)

    def test_the_jwt_restrictions_read_are_the_ones_each_schema_has(self) -> None:
        candidates = (
            "AllowedAudience",
            "AllowedClients",
            "AllowedScopes",
            "CustomClaims",
            "AllowedWorkloadConfiguration",
        )
        for kind in (Kind.GATEWAY, Kind.RUNTIME, Kind.HARNESS):
            type_name = model.resource_type(kind).cloudformation
            prefix = "AuthorizerConfiguration.CustomJWTAuthorizer."
            in_schema = {n for n in candidates if snapshots.has_property(type_name, prefix + n)}
            derivation = tc_facts.fact("jwt_issuer_only").derivation(kind)
            read = {r.path.removeprefix(prefix) for r in derivation.of(Dialect.CLOUDFORMATION)}
            assert read == in_schema, kind
            assert all(r.present == FALSE for r in derivation.readings)

    def test_the_secret_detector_the_table_names_is_its_own(self) -> None:
        """Not the key-name detector behind MCP_SECRET_IN_CONFIG, which reads the name."""
        for derivation in tc_facts.fact("has_literal_secret_env").derivations:
            assert "threatcode.agentcore.tc_facts.literal_secret_env" in derivation.rule
            assert "never because of the name alone" in derivation.rule
            assert "mcp_config" not in derivation.rule
        assert tc_facts.literal_secret_env([("LOG_LEVEL", "debug")]) is TriState.FALSE

    def test_the_policy_definition_has_the_two_forms_the_table_reads(self) -> None:
        (derivation,) = tc_facts.fact("permits_everything").derivations
        assert [r.path for r in derivation.of(Dialect.CLOUDFORMATION)] == [
            "Definition.Cedar.Statement",
            "Definition.Policy.Statement",
        ]
        assert [r.path for r in derivation.of(Dialect.TERRAFORM)] == ["definition.cedar.statement"]
        assert "Dogwood" in derivation.rule

    def test_role_readings_name_iam_properties_of_the_vendored_schemas(self) -> None:
        types = {
            reading.type_name
            for item in tc_facts.role_facts()
            for reading in item.derivations[0].of(Dialect.CLOUDFORMATION)
        }
        assert types == {
            "AWS::IAM::Role",
            "AWS::IAM::Policy",
            "AWS::IAM::RolePolicy",
            "AWS::IAM::ManagedPolicy",
        }
        full_access = tc_facts.fact("attaches_full_access_policy").derivations[0].rule
        for name in model.FULL_ACCESS_MANAGED_POLICIES:
            assert name in full_access
        assert model.AGENTCORE_SERVICE_PRINCIPAL == "bedrock-agentcore.amazonaws.com"
        assert model.AGENTCORE_SERVICE_PRINCIPAL in (
            tc_facts.fact("is_agentcore_execution_role").derivations[0].rule
        )


class TestPagesReadLive:
    def test_every_page_is_an_aws_documentation_page_read_on_a_past_day(self) -> None:
        pages = [(item.name, page) for item in FACTS for page in item.pages]
        assert len(pages) >= 10
        today = validators.latest_date_on_earth()
        for name, page in pages:
            assert page.url.startswith("https://docs.aws.amazon.com/bedrock-agentcore"), name
            assert page.says.strip().endswith("."), name
            assert date.fromisoformat(page.checked) <= today, name
        assert tc_facts.LIVE_CHECK_DATE == "2026-11-21"

    def test_a_reading_gives_the_values_it_lists(self) -> None:
        reading = Reading(
            Dialect.TERRAFORM,
            "aws_bedrockagentcore_gateway",
            "exception_level",
            values=(("DEBUG", TRUE),),
            absent=FALSE,
        )
        assert reading.fact_values == (TRUE, FALSE)
        assert not reading.machine_checked


# ---------------------------------------------------------------------------
# The value every reading gives (review finding M3)
# ---------------------------------------------------------------------------

L = PropertyState.LITERAL
NOT_LISTED = "A_VALUE_NO_SCHEMA_LISTS"

# What each reading gives, written here and not read from the table:
# CloudFormation path, Terraform path ("" when there is none), the fact value of each
# literal, and the value when the property is present, absent and computed (Terraform).
Pin = tuple[str, str, dict[str, str], str | None, str | None, str | None]


def _pin(
    cloudformation: str,
    terraform: str,
    literals: dict[str, str] | None = None,
    *,
    present: str | None = None,
    absent: str | None = None,
    computed: str | None = None,
) -> Pin:
    return (cloudformation, terraform, literals or {}, present, absent, computed)


_JWT_CFN = "AuthorizerConfiguration.CustomJWTAuthorizer"
_JWT_TF = "authorizer_configuration.custom_jwt_authorizer"
_AUTHORIZER = [
    _pin(_JWT_CFN, _JWT_TF, present="custom_jwt"),
    _pin("AuthorizerConfiguration", "authorizer_configuration", absent="aws_iam"),
]
_JWT_FOUR = [
    _pin(f"{_JWT_CFN}.AllowedAudience", f"{_JWT_TF}.allowed_audience", present="false"),
    _pin(f"{_JWT_CFN}.AllowedClients", f"{_JWT_TF}.allowed_clients", present="false"),
    _pin(f"{_JWT_CFN}.AllowedScopes", f"{_JWT_TF}.allowed_scopes", present="false"),
    _pin(f"{_JWT_CFN}.CustomClaims", f"{_JWT_TF}.custom_claim", present="false"),
]
_WORKLOAD_TF = _pin("", f"{_JWT_TF}.allowed_workload_configuration", present="false")
_WORKLOAD_BOTH = _pin(
    f"{_JWT_CFN}.AllowedWorkloadConfiguration",
    f"{_JWT_TF}.allowed_workload_configuration",
    present="false",
)
_PUBLIC_VPC = {"PUBLIC": "public", "VPC": "vpc"}
_NETWORK = ("NetworkConfiguration.NetworkMode", "network_configuration.network_mode")
_HARNESS_NETWORK = (
    "Environment.AgentCoreRuntimeEnvironment.NetworkConfiguration.NetworkMode",
    "environment.agentcore_runtime_environment.network_configuration.network_mode",
)
_ENV = [_pin("EnvironmentVariables", "environment_variables", absent="false")]


def _is_set(cloudformation: str, terraform: str) -> list[Pin]:
    return [_pin(cloudformation, terraform, present="true", absent="false", computed="true")]


_TARGET_MEMBERS = {
    "mcp_lambda": ("Mcp.Lambda", "mcp.lambda"),
    "mcp_open_api_schema": ("Mcp.OpenApiSchema", "mcp.open_api_schema"),
    "mcp_smithy_model": ("Mcp.SmithyModel", "mcp.smithy_model"),
    "mcp_server": ("Mcp.McpServer", "mcp.mcp_server"),
    "mcp_api_gateway": ("Mcp.ApiGateway", "mcp.api_gateway"),
    "mcp_connector": ("Mcp.Connector", "mcp.connector"),
    "http_agentcore_runtime": ("Http.AgentcoreRuntime", "http.agentcore_runtime"),
    "http_passthrough": ("Http.Passthrough", "http.passthrough"),
    "http_connector": ("Http.Connector", ""),
    "inference_connector": ("Inference.Connector", "inference.connector"),
    "inference_provider": ("Inference.Provider", "inference.provider"),
}
_CREDENTIAL_LITERALS = {
    "GATEWAY_IAM_ROLE": "gateway_iam_role",
    "OAUTH": "oauth",
    "API_KEY": "api_key",
    "CALLER_IAM_CREDENTIALS": "caller_iam_credentials",
    "JWT_PASSTHROUGH": "jwt_passthrough",
}
_VALIDATION = {"IGNORE_ALL_FINDINGS": "true", "FAIL_ON_ANY_FINDINGS": "false"}

PINNED: dict[str, dict[Kind, list[Pin]]] = {
    "inbound_auth": {
        Kind.GATEWAY: [
            _pin(
                "AuthorizerType",
                "authorizer_type",
                {
                    "CUSTOM_JWT": "custom_jwt",
                    "AWS_IAM": "aws_iam",
                    "NONE": "none",
                    "AUTHENTICATE_ONLY": "authenticate_only",
                },
            )
        ],
        Kind.RUNTIME: _AUTHORIZER,
        Kind.HARNESS: _AUTHORIZER,
    },
    "jwt_issuer_only": {
        Kind.GATEWAY: [*_JWT_FOUR, _WORKLOAD_TF],
        Kind.RUNTIME: [*_JWT_FOUR, _WORKLOAD_BOTH],
        Kind.HARNESS: [*_JWT_FOUR, _WORKLOAD_TF],
    },
    "network_mode": {
        Kind.RUNTIME: [_pin(*_NETWORK, _PUBLIC_VPC)],
        Kind.HARNESS: [_pin(*_HARNESS_NETWORK, _PUBLIC_VPC)],
        Kind.CODE_INTERPRETER: [_pin(*_NETWORK, {**_PUBLIC_VPC, "SANDBOX": "sandbox"})],
        Kind.BROWSER: [_pin(*_NETWORK, _PUBLIC_VPC)],
    },
    "has_literal_secret_env": {Kind.RUNTIME: _ENV, Kind.HARNESS: _ENV},
    "has_execution_role": {
        Kind.CODE_INTERPRETER: _is_set("ExecutionRoleArn", "execution_role_arn"),
        Kind.BROWSER: _is_set("ExecutionRoleArn", "execution_role_arn"),
    },
    "policy_engine_mode": {
        Kind.GATEWAY: [
            _pin(
                "PolicyEngineConfiguration.Mode",
                "policy_engine_configuration.mode",
                {"ENFORCE": "enforce", "LOG_ONLY": "log_only"},
            ),
            _pin("PolicyEngineConfiguration", "policy_engine_configuration", absent="none"),
        ]
    },
    "debug_exceptions": {
        Kind.GATEWAY: [_pin("ExceptionLevel", "exception_level", {"DEBUG": "true"}, absent="false")]
    },
    "uses_customer_managed_key": {
        Kind.GATEWAY: _is_set("KmsKeyArn", "kms_key_arn"),
        Kind.MEMORY: _is_set("EncryptionKeyArn", "encryption_key_arn"),
        Kind.POLICY_ENGINE: _is_set("EncryptionKeyArn", "encryption_key_arn"),
    },
    "target_kind": {
        Kind.GATEWAY_TARGET: [
            _pin(
                f"TargetConfiguration.{cloudformation}",
                f"target_configuration.{terraform}" if terraform else "",
                present=value,
            )
            for value, (cloudformation, terraform) in _TARGET_MEMBERS.items()
        ]
    },
    "credential_provider_type": {
        Kind.GATEWAY_TARGET: [
            _pin(
                "CredentialProviderConfigurations.*.CredentialProviderType",
                "",
                _CREDENTIAL_LITERALS,
            ),
            _pin(
                "CredentialProviderConfigurations",
                "credential_provider_configuration",
                absent="none",
            ),
            *(
                _pin("", f"credential_provider_configuration.{value}", present=value)
                for value in _CREDENTIAL_LITERALS.values()
            ),
        ]
    },
    "enforcement_mode": {
        Kind.POLICY: [
            _pin(
                "EnforcementMode", "", {"ACTIVE": "active", "LOG_ONLY": "log_only"}, absent="active"
            )
        ]
    },
    "ignores_validation_findings": {
        Kind.POLICY: [_pin("ValidationMode", "validation_mode", _VALIDATION, absent="false")]
    },
}

# Facts whose readings decide nothing on their own: the derivation's rule says how they
# combine, or the fact is a reference. Any state of any reading is unknown.
DECIDED_BY_RULE = {
    "kind",
    "permits_everything",
    "allows_any_principal",
    "attached_to_inbound_auth",
    "execution_role",
    "policy_engine",
    "gateway",
    "lambda_function",
    "runtime",
    "attached_to",
    *EXPECTED_ROLE_FACTS,
    *EXPECTED_OTHER_FACTS,
}


def _expected_readings(pins: list[Pin], dialect: Dialect) -> dict[str, Pin]:
    index = 0 if dialect is Dialect.CLOUDFORMATION else 1
    return {pin[index]: pin for pin in pins if pin[index]}


class TestEveryValueIsPinned:
    def test_every_fact_is_pinned_or_named_as_decided_by_its_rule(self) -> None:
        assert set(PINNED) | DECIDED_BY_RULE == set(tc_facts.FACT_NAMES)
        assert not set(PINNED) & DECIDED_BY_RULE
        for name, by_kind in PINNED.items():
            assert set(by_kind) == set(tc_facts.fact(name).kinds), name

    @pytest.mark.parametrize("name", sorted(PINNED))
    def test_the_value_for_absent_for_each_literal_and_for_unknown(self, name: str) -> None:
        entry = tc_facts.fact(name)
        for kind, pins in PINNED[name].items():
            derivation = entry.derivation(kind)
            for dialect in Dialect:
                expected = _expected_readings(pins, dialect)
                readings = {reading.path: reading for reading in derivation.of(dialect)}
                assert set(readings) == set(expected), (name, kind, dialect)
                for path, reading in readings.items():
                    where = (name, kind.value, dialect.value, path)
                    _, _, literals, present, absent, computed = expected[path]
                    if dialect is Dialect.CLOUDFORMATION:
                        computed = None  # only a plan marks a value as computed
                    # the absent case
                    assert reading.gives(PropertyState.ABSENT) == (absent or "unknown"), where
                    # each literal, and no other
                    assert dict(reading.values) == literals, where
                    for literal, value in literals.items():
                        assert reading.gives(L, literal) == value, (*where, literal)
                    # unknown: a literal the table does not list, a value that is not a
                    # literal, a computed value and whatever cannot be read
                    assert reading.gives(L, NOT_LISTED) == (present or "unknown"), where
                    assert reading.gives(PropertyState.PRESENT) == (present or "unknown"), where
                    assert reading.gives(PropertyState.COMPUTED) == (computed or "unknown"), where
                    assert reading.gives(PropertyState.UNDETERMINED) == "unknown", where
                    # and every value it gives is one the fact can hold
                    assert set(reading.fact_values) <= set(entry.definite_values), where

    @pytest.mark.parametrize("name", sorted(DECIDED_BY_RULE))
    def test_a_fact_decided_by_its_rule_gets_nothing_from_a_single_reading(self, name: str) -> None:
        for derivation in tc_facts.fact(name).derivations:
            assert derivation.rule.strip()
            for reading in derivation.readings:
                assert reading.fact_values == (), (name, reading.path)
                for state in PropertyState:
                    literal = NOT_LISTED if state is L else None
                    assert reading.gives(state, literal) == "unknown", (name, reading.path, state)

    def test_the_seven_values_a_mutation_of_the_table_once_survived(self) -> None:
        """Each line is a value the review changed without a test noticing."""

        def reading(name: str, kind: Kind, dialect: Dialect, path: str) -> Reading:
            (found,) = [
                r for r in tc_facts.fact(name).derivation(kind).of(dialect) if r.path == path
            ]
            return found

        cfn, tf, absent = Dialect.CLOUDFORMATION, Dialect.TERRAFORM, PropertyState.ABSENT
        gateway, policy, target = Kind.GATEWAY, Kind.POLICY, Kind.GATEWAY_TARGET
        debug = reading("debug_exceptions", gateway, cfn, "ExceptionLevel")
        assert debug.gives(absent) == "false"
        assert reading("debug_exceptions", gateway, tf, "exception_level").gives(L, "DEBUG") == (
            "true"
        )
        engine = reading("policy_engine_mode", gateway, cfn, "PolicyEngineConfiguration")
        assert engine.gives(absent) == "none"
        for dialect, path in ((cfn, "ValidationMode"), (tf, "validation_mode")):
            validation = reading("ignores_validation_findings", policy, dialect, path)
            assert validation.gives(absent) == "false"
            assert validation.gives(L, "IGNORE_ALL_FINDINGS") == "true"
            assert validation.gives(L, "FAIL_ON_ANY_FINDINGS") == "false"
        env = reading("has_literal_secret_env", Kind.RUNTIME, cfn, "EnvironmentVariables")
        assert env.gives(absent) == "false"
        credentials = reading(
            "credential_provider_type", target, cfn, "CredentialProviderConfigurations"
        )
        assert credentials.gives(absent) == "none"

    def test_a_literal_goes_with_the_literal_state_only(self) -> None:
        reading = tc_facts.fact("debug_exceptions").derivations[0].readings[0]
        with pytest.raises(ValueError, match="a literal goes with"):
            reading.gives(PropertyState.ABSENT, "DEBUG")
        with pytest.raises(ValueError, match="a literal goes with"):
            reading.gives(PropertyState.LITERAL)

    def test_a_listed_literal_wins_over_present(self) -> None:
        reading = Reading(
            Dialect.CLOUDFORMATION, "AWS::X::Y", "P", values=(("OFF", FALSE),), present=TRUE
        )
        assert reading.gives(L, "OFF") == FALSE
        assert reading.gives(L, "anything else") == TRUE
        assert reading.gives(PropertyState.PRESENT) == TRUE

    def test_stored_values_are_booleans_for_a_tri_state_fact(self) -> None:
        assert tc_facts.stored("true") is True
        assert tc_facts.stored("false") is False
        assert tc_facts.stored("unknown") == "unknown"
        assert tc_facts.stored("aws_iam") == "aws_iam"
        assert tc_facts.fact("has_execution_role").stored_values == (True, False)
        assert tc_facts.fact("inbound_auth").stored_values == (
            "aws_iam",
            "custom_jwt",
            "none",
            "authenticate_only",
        )
        for item in FACTS:
            for value in item.stored_values:
                # what the table stores is what the typed model stores
                assert value is True or value is False or isinstance(value, str)

    def test_a_value_the_provider_computes_is_not_a_value_that_was_set(self) -> None:
        """Stream NORMALIZE found it on a real plan: an unset harness map is unknown."""
        assert "optional and" in (tc_facts.__doc__ or "")
        assert "PropertyState.UNDETERMINED" in (tc_facts.__doc__ or "")
        harness = tc_facts.fact("has_literal_secret_env").derivation(Kind.HARNESS)
        assert "an unset Terraform harness map is unknown" in harness.rule
        for reading in harness.of(Dialect.TERRAFORM):
            assert reading.gives(PropertyState.UNDETERMINED) == "unknown"
            assert reading.gives(PropertyState.COMPUTED) == "unknown"


# ---------------------------------------------------------------------------
# Facts that other modules define (review finding D1) and the reserved key (M2)
# ---------------------------------------------------------------------------


class TestEveryKeyUnderTcIsListed:
    def test_the_facts_other_modules_write_are_in_the_table(self) -> None:
        assert {item.name for item in OTHER_FACTS} == EXPECTED_OTHER_FACTS
        assert tc_facts.fact(roles.ALL_ACTIONS_FACT).defined_in == (
            "threatcode.iam.roles.ALL_ACTIONS_FACT"
        )
        assert tc_facts.fact(roles.OPEN_TRUST_FACT).defined_in == (
            "threatcode.iam.roles.OPEN_TRUST_FACT"
        )
        assert tc_facts.fact(normalize.PROBLEM_FACT).defined_in == (
            "threatcode.agentcore.normalize.PROBLEM_FACT"
        )
        assert tuple(ALL_FACTS) == (*FACTS, *OTHER_FACTS)
        assert len({item.name for item in ALL_FACTS}) == len(ALL_FACTS)

    def test_the_constant_each_names_holds_its_name(self) -> None:
        import importlib

        for item in OTHER_FACTS:
            module_name, _, constant = item.defined_in.rpartition(".")
            assert getattr(importlib.import_module(module_name), constant) == item.name

    def test_they_are_not_facts_of_the_typed_model(self) -> None:
        assert all(item.in_model for item in FACTS)
        assert not any(item.in_model for item in OTHER_FACTS)
        fields = set(model.field_types(model.IamRoleFacts))
        for cls in model.RESOURCE_CLASSES.values():
            fields |= set(model.field_types(cls))
        assert not fields & EXPECTED_OTHER_FACTS
        for kind in Kind:
            assert not {f.name for f in tc_facts.facts_of_kind(kind)} & EXPECTED_OTHER_FACTS
        assert not {f.name for f in tc_facts.role_facts()} & EXPECTED_OTHER_FACTS

    def test_who_carries_them(self) -> None:
        wildcard = tc_facts.fact("grants_all_actions")
        assert wildcard.carrier is Carrier.IAM_POLICY_HOLDER
        assert wildcard.type is FactType.TRI_STATE
        (derivation,) = wildcard.derivations
        assert {r.type_name for r in derivation.readings} == {
            "AWS::IAM::Role",
            "AWS::IAM::Policy",
            "AWS::IAM::RolePolicy",
            "AWS::IAM::ManagedPolicy",
            "aws_iam_role",
            "aws_iam_role_policy",
            "aws_iam_policy",
        }
        assert all("olicy" in r.path for r in derivation.readings)
        open_trust = tc_facts.fact("trust_allows_anyone")
        assert open_trust.carrier is Carrier.IAM_ROLE
        problem = tc_facts.fact("normalization_problem")
        assert problem.type is FactType.TEXT and problem.carrier is Carrier.AGENTCORE
        assert set(problem.kinds) == set(Kind)

    def test_the_keys_match_the_interface_of_the_normalizer(self) -> None:
        assert normalize.TC_KEY == model.RESERVED_KEY
        assert normalize.UNKNOWN == model.UNKNOWN
        assert normalize.KIND_FACT == model.KIND_FACT
        assert {d.value for d in normalize.Dialect} == {d.value for d in Dialect}

    def test_a_fact_another_module_defines_must_say_where(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _tampered(monkeypatch, "trust_allows_anyone", {"defined_in": ""})
        assert (
            "_tc.trust_allows_anyone: names no constant of another module that defines it"
            in tc_facts.check_fact_table()
        )

    def test_a_model_fact_does_not_claim_another_module(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _tampered(monkeypatch, "debug_exceptions", {"defined_in": "threatcode.iam.roles.X"})
        assert (
            "_tc.debug_exceptions: a fact another module defines belongs in OTHER_FACTS"
            in tc_facts.check_fact_table()
        )

    def test_the_table_says_the_reserved_key_is_never_read_from_input(self) -> None:
        text = " ".join((tc_facts.__doc__ or "").split())
        assert "``_tc`` is always computed and never read from the input" in text
        assert "for every resource of every type, AgentCore or not" in text
        assert "normalize.without_facts" in text and "normalize.with_facts" in text

    def test_the_role_wildcard_fact_reads_attached_customer_policies_too(self) -> None:
        (derivation,) = tc_facts.fact("grants_all_agentcore_actions").derivations
        paths = {(r.type_name, r.path) for r in derivation.readings}
        assert ("AWS::IAM::Role", "ManagedPolicyArns.*") in paths
        assert ("aws_iam_role_policy_attachment", "policy_arn") in paths
        assert "customer managed policies of the input that are attached to it" in derivation.rule


# ---------------------------------------------------------------------------
# Credentials by shape (review finding B1)
# ---------------------------------------------------------------------------

SECRET_ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/search-AbCdEf"
PROVIDER_ARN = (
    "arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/"
    "apikeycredentialprovider/search"
)
# a value no input states: a reference, a parameter, a value computed at plan time
REF = None

# label, where the block comes from, the variables, the fact
ENV_BLOCKS: list[tuple[str, str, dict[str, EnvValue], TriState]] = [
    (
        "aws sample: weather agent, CloudFormation",
        "awslabs/amazon-bedrock-agentcore-samples 04-infrastructure-as-code/cloudformation/"
        "end-to-end-weather-agent: every value is a GetAtt, a Ref or a Sub",
        {
            "BROWSER_ID": REF,
            "CODE_INTERPRETER_ID": REF,
            "MEMORY_ID": REF,
            "RESULTS_BUCKET": REF,
            "AWS_REGION": REF,
        },
        TriState.UNKNOWN,
    ),
    (
        "aws sample: multi-agent orchestrator, CloudFormation",
        "same repository, cloudformation/multi-agent-runtime: AGENT2_ARN is a GetAtt",
        {"AGENT2_ARN": REF},
        TriState.UNKNOWN,
    ),
    (
        "aws sample: weather agent, Terraform plan",
        "same repository, terraform/end-to-end-weather-agent/main.tf as a plan resolves it",
        {
            "AWS_REGION": "us-east-1",
            "AWS_DEFAULT_REGION": "us-east-1",
            "RESULTS_BUCKET": "weather-agent-results-123456789012",
            "BROWSER_ID": REF,
            "CODE_INTERPRETER_ID": REF,
            "MEMORY_ID": REF,
        },
        TriState.UNKNOWN,
    ),
    (
        "aws sample: specialist runtime, Terraform plan",
        "same repository, terraform/multi-agent-runtime/specialist.tf",
        {"AWS_REGION": "us-east-1", "AWS_DEFAULT_REGION": "us-east-1"},
        TriState.FALSE,
    ),
    (
        "aws documentation: observability",
        "docs.aws.amazon.com bedrock-agentcore devguide observability-configure.html",
        {
            "AGENT_OBSERVABILITY_ENABLED": "true",
            "OTEL_PYTHON_DISTRO": "aws_distro",
            "OTEL_PYTHON_CONFIGURATOR": "aws_configurator",
            "OTEL_RESOURCE_ATTRIBUTES": (
                "service.name=checkout-agent,aws.log.group.names=/aws/bedrock-agentcore/"
                "runtimes/checkout_agent-Ab12Cd34Ef,cloud.resource_id=arn:aws:"
                "bedrock-agentcore:us-east-1:123456789012:runtime/checkout_agent-Ab12Cd34Ef"
            ),
            "OTEL_EXPORTER_OTLP_LOGS_HEADERS": (
                "x-aws-log-group=/aws/bedrock-agentcore/runtimes/checkout_agent-Ab12Cd34Ef,"
                "x-aws-log-stream=runtime-logs,x-aws-metric-namespace=bedrock-agentcore"
            ),
            "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
            "OTEL_TRACES_EXPORTER": "otlp",
            "OTEL_SERVICE_NAME": "checkout-agent",
        },
        TriState.FALSE,
    ),
    (
        "provider documentation example",
        "hashicorp/aws 6.73.0 bedrockagentcore_agent_runtime, MCP server with JWT authorizer",
        {"LOG_LEVEL": "INFO", "ENV": "production"},
        TriState.FALSE,
    ),
    (
        "the setup the rule's own mitigation recommends",
        "the secret stays in Secrets Manager or a credential provider; the agent gets its "
        "identifier (review finding B1: all of these fired)",
        {
            "SECRET_ARN": SECRET_ARN,
            "API_KEY_SECRET_NAME": "prod/search/api-key",
            "OAUTH_TOKEN_URL": "https://auth.example.com/oauth2/token",
            "TOKEN_ENDPOINT": "https://agents.auth.us-east-1.amazoncognito.com/oauth2/token",
            "COGNITO_AUTH_DOMAIN": "agents.auth.us-east-1.amazoncognito.com",
            "AUTH_MODE": "cognito-jwt",
            "AUTHORIZER_TYPE": "CUSTOM_JWT",
            "CREDENTIAL_PROVIDER_NAME": "github-oauth2-provider",
            "API_KEY_CREDENTIAL_PROVIDER_ARN": PROVIDER_ARN,
            "MAX_OUTPUT_TOKENS": "16000000",
            "TOKEN_BUDGET": "200000",
        },
        TriState.FALSE,
    ),
    (
        "cognito identifiers of a JWT runtime",
        "pool id, client id and discovery URL as runtime-oauth.html has the agent read them",
        {
            "COGNITO_USER_POOL_ID": "us-east-1_Ab12Cd34E",
            "COGNITO_CLIENT_ID": "1h57kf5cpq17m0eml12abcdefg",
            "DISCOVERY_URL": (
                "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Ab12Cd34E/"
                ".well-known/openid-configuration"
            ),
            "JWT_AUDIENCE": "my-app",
        },
        TriState.FALSE,
    ),
    (
        "numbers and switches",
        "YAML numbers and booleans reach the fact as literals that are not text",
        {"MAX_TOKENS": 16000, "TEMPERATURE": 0.2, "DEBUG": False, "API_TOKEN_TTL": 3600},
        TriState.FALSE,
    ),
    ("an empty map", "EnvironmentVariables: {}", {}, TriState.FALSE),
    (
        "placeholders and documented sample keys",
        "what a template holds before a real value is filled in; AWS's sample key pair",
        {
            "API_KEY": "<your-api-key>",
            "OPENAI_API_KEY": "${OPENAI_API_KEY}",
            "DB_PASSWORD": "changeme",
            "SERVICE_TOKEN": "xxxxxxxxxxxxxxxxxxxxxxxx",
            "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
            "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "DATABASE_URL": "postgres://user:password@localhost:5432/app",
        },
        TriState.FALSE,
    ),
    (
        "identifiers under names that end in a word for a secret",
        "a KMS key id, a secret's name and a mode are identifiers whatever the variable is called",
        {
            "ENCRYPTION_KEY": "1234abcd-12ab-34cd-56ef-1234567890ab",
            "SIGNING_KEY": "mrk-1234abcd12ab34cd56ef1234567890ab",
            "DB_SECRET": "prod/orders/database-credentials",
            "SESSION_TOKEN": "cognito-jwt-2024-authorizer",
            "API_SECRET": SECRET_ARN,
            "WEBHOOK_SECRET": "{{resolve:secretsmanager:prod/hooks:SecretString:signing}}",
        },
        TriState.FALSE,
    ),
    (
        "a literal vendor key",
        "an API key in the form its vendor documents",
        {"LOG_LEVEL": "INFO", "OPENAI_API_KEY": "sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"},
        TriState.TRUE,
    ),
    (
        "a literal AWS secret access key",
        "forty characters of opaque material under a name that ends in KEY",
        {
            "AWS_ACCESS_KEY_ID": "AKIA" + "Q3EGRSTUVWXY2ZAB",
            "AWS_SECRET_ACCESS_KEY": "x9Lk" + "2mPq7RsT4uVw8YzA1bC3dE5fG6hJ0kLmNoPq",
        },
        TriState.TRUE,
    ),
    (
        "a literal password",
        "a generated password under DB_PASSWORD",
        {
            "DB_HOST": "orders.cluster-abc.us-east-1.rds.amazonaws.com",
            "DB_PASSWORD": "Qw7!xK2p9LmZ4rT8vB",
        },
        TriState.TRUE,
    ),
    (
        "a token under a name that says nothing",
        "a GitHub token is one by its format alone",
        {"UPSTREAM": "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB"},
        TriState.TRUE,
    ),
    (
        "a database URL with its password",
        "a connection string that carries the password",
        {"DATABASE_URL": "postgres://orders:Xk29fjq0Zp@db.internal:5432/orders"},
        TriState.TRUE,
    ),
    (
        "a credential beside references",
        "one literal credential decides, whatever the other values are",
        {"MEMORY_ID": REF, "SLACK_BOT_TOKEN": "xoxb-123456789012-1234567890123-AbCdEfGhIjKl"},
        TriState.TRUE,
    ),
    (
        "a secret name whose value is a parameter",
        "the template holds no value, so the fact is not false",
        {"LOG_LEVEL": "INFO", "API_KEY": REF},
        TriState.UNKNOWN,
    ),
]

# name, value, the shape (None: not a credential)
SHAPES: list[tuple[str, str, CredentialShape | None]] = [
    ("API_KEY", "sk-live-0123456789abcdef", CredentialShape.SK_PREFIXED_KEY),
    ("ANTHROPIC_KEY", "sk-ant-api03-Ab12Cd34Ef56Gh78Ij90", CredentialShape.SK_PREFIXED_KEY),
    ("NOTE", "sk-some-words-that-are-only-prose", None),
    ("GH", "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB", CredentialShape.GITHUB_TOKEN),
    ("GH", "ghp_tooshort", None),
    (
        "GH",
        "github_pat_"
        + "Ab12Cd34Ef56Gh78Ij90Kl_"
        + "Mn34Op56Qr78St90Uv12Wx34Yz56Ab78Cd90Ef12Gh34Ij56Kl78Mn90Op1",
        CredentialShape.GITHUB_TOKEN,
    ),
    ("SLACK", "xoxb-123456789012-1234567890123-AbCdEfGhIjKl", CredentialShape.SLACK_TOKEN),
    ("STRIPE", "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc", CredentialShape.STRIPE_LIVE_KEY),
    ("MAPS", "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q", CredentialShape.GOOGLE_API_KEY),
    ("MAPS", "AIza" + "tooshort", None),
    (
        "ID_TOKEN",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlLWJ5dGVzLWhlcmU",
        CredentialShape.JSON_WEB_TOKEN,
    ),
    (
        "AUTHORIZATION",
        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlLWJ5dGVzLWhlcmU",
        CredentialShape.JSON_WEB_TOKEN,
    ),
    ("TLS", "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...", CredentialShape.PRIVATE_KEY),
    ("TLS_CERT", "-----BEGIN CERTIFICATE-----\nMIIDdz...", None),
    ("DSN", "postgres://app:Xk29fjq0Zp@db.internal/app", CredentialShape.URL_WITH_PASSWORD),
    ("DSN", "postgres://app@db.internal/app", None),
    ("DSN", "postgres://app:${DB_PASSWORD}@db.internal/app", None),
    ("DSN", "postgres://app:password@db.internal/app", None),
    ("ENDPOINT", "https://bedrock-agentcore.us-east-1.amazonaws.com:443/runtimes", None),
    (
        "CLIENT_SECRET",
        "1h57kf5cpq17m0eml12abcdefg9hijklmnopqrstuv0wxyz",
        CredentialShape.OPAQUE_UNDER_SECRET_NAME,
    ),
    ("CLIENT_ID", "1h57kf5cpq17m0eml12abcdefg9hijklmnopqrstuv0wxyz", None),
    ("dbPassword", "Qw7!xK2p9LmZ4rT8vB", CredentialShape.OPAQUE_UNDER_SECRET_NAME),
    ("DB_PASSWORD", "hunter2", None),
    ("DB_PASSWORD", "correct-horse-battery-staple", None),
    ("API_TOKEN", "0123456789abcdef0123456789abcdef", CredentialShape.OPAQUE_UNDER_SECRET_NAME),
    ("API_TOKEN_SHA256", "0123456789abcdef0123456789abcdef", None),
    ("SECRET_KEY_BASE", "0123456789abcdef0123456789abcdef", None),
    ("API_KEY", "550e8400-e29b-41d4-a716-446655440000", None),
    ("ACCESS_KEY", "AKIA" + "Q3EGRSTUVWXY2ZAB", None),
    ("SSH_PUBLIC_KEY", "AAAAB3NzaC1yc2EAAAADAQABAAABgQC7vbqajDw4o6gJy8", None),
    ("MAX_TOKEN", "4096", None),
]

NAMES: dict[str, bool] = {
    "DB_PASSWORD": True,
    "dbPassword": True,
    "REDIS_PASSWD": True,
    "KEYSTORE_PASSPHRASE": True,
    "CLIENT_SECRET": True,
    "clientSecret": True,
    "GITHUB_TOKEN": True,
    "SLACK_BOT_TOKEN": True,
    "APIKEY": True,
    "ApiKey": True,
    "OPENAI_API_KEY": True,
    "X-API-Key": True,
    "AWS_SECRET_ACCESS_KEY": True,
    "PRIVATE_KEY": True,
    "ENCRYPTION_KEY": True,
    "SERVICE_CREDENTIALS": True,
    "API_KEY_2": True,
    "SECRET_VALUE": True,
    "TOKEN_STRING": True,
    # a secret word that is not the last word names something about a secret
    "SECRET_ARN": False,
    "SECRET_NAME": False,
    "SECRET_ID": False,
    "API_KEY_SECRET_NAME": False,
    "OAUTH_TOKEN_URL": False,
    "TOKEN_ENDPOINT": False,
    "COGNITO_AUTH_DOMAIN": False,
    "AUTH_MODE": False,
    "AUTHORIZER_TYPE": False,
    "CREDENTIAL_PROVIDER_NAME": False,
    "API_KEY_CREDENTIAL_PROVIDER_ARN": False,
    "TOKEN_BUDGET": False,
    "TOKEN_TTL": False,
    "PASSWORD_FILE": False,
    "API_KEY_HEADER": False,
    # a count, not a token
    "MAX_OUTPUT_TOKENS": False,
    "MAX_TOKENS": False,
    # KEY without a word that makes it a secret
    "PARTITION_KEY": False,
    "SORT_KEY": False,
    "S3_KEY": False,
    "KMS_KEY": False,
    "CACHE_KEY": False,
    "KEY": False,
    # never public material
    "SSH_PUBLIC_KEY": False,
    "PUBLIC_API_KEY": False,
    # nothing to do with secrets
    "LOG_LEVEL": False,
    "AWS_REGION": False,
    "": False,
    "123": False,
}

_NEVER_CREDENTIALS = st.one_of(
    st.from_regex(
        r"arn:aws:[a-z0-9-]{2,20}:[a-z0-9-]{0,12}:[0-9]{12}:[A-Za-z0-9/_+=.@-]{1,60}",
        fullmatch=True,
    ),
    st.from_regex(r"https://[a-z0-9.-]{3,40}(/[A-Za-z0-9._~-]{1,20}){0,4}", fullmatch=True),
    st.integers(min_value=0, max_value=10**30).map(str),
    st.sampled_from(
        ["cognito-jwt", "CUSTOM_JWT", "AWS_IAM", "enabled", "production", "us-east-1", "true"]
    ),
    st.uuids().map(str),
)
_ANY_NAME = st.one_of(st.sampled_from(sorted(NAMES)), st.text(max_size=40))


class TestCredentialsByShape:
    @pytest.mark.parametrize(
        ("variables", "expected"),
        [pytest.param(block[2], block[3], id=block[0]) for block in ENV_BLOCKS],
    )
    def test_the_fact_for_real_looking_environment_blocks(
        self, variables: dict[str, EnvValue], expected: TriState
    ) -> None:
        assert tc_facts.literal_secret_env(variables.items()) is expected
        # the order of the variables does not matter
        assert tc_facts.literal_secret_env(reversed(list(variables.items()))) is expected

    def test_the_table_holds_every_answer_and_aws_s_own_samples(self) -> None:
        answers = {block[3] for block in ENV_BLOCKS}
        assert answers == {TriState.TRUE, TriState.FALSE, TriState.UNKNOWN}
        sources = " ".join(block[1] for block in ENV_BLOCKS)
        assert "awslabs/amazon-bedrock-agentcore-samples" in sources
        assert "observability-configure.html" in sources
        assert len(ENV_BLOCKS) >= 18
        assert len({block[0] for block in ENV_BLOCKS}) == len(ENV_BLOCKS)

    def test_nothing_the_review_saw_fire_is_a_credential(self) -> None:
        """The four of the finding and the seven more of the reviewer's notes."""
        recommended = dict(ENV_BLOCKS[6][2])
        assert len(recommended) == 11
        for name, value in recommended.items():
            assert isinstance(value, str)
            assert tc_facts.credential_shape(name, value) is None, name

    @pytest.mark.parametrize(("name", "value", "expected"), SHAPES)
    def test_the_shape_of_one_value(
        self, name: str, value: str, expected: CredentialShape | None
    ) -> None:
        assert tc_facts.credential_shape(name, value) is expected

    def test_every_shape_has_a_value_that_shows_it(self) -> None:
        assert {shape for _, _, shape in SHAPES if shape is not None} == set(CredentialShape)

    @pytest.mark.parametrize(("name", "expected"), sorted(NAMES.items()))
    def test_a_name_says_secret_only_by_its_last_word(self, name: str, expected: bool) -> None:
        assert tc_facts.names_a_secret(name) is expected

    def test_a_secret_name_alone_proves_nothing(self) -> None:
        """What the detector behind MCP_SECRET_IN_CONFIG takes as proof."""
        for name in (n for n, secret in NAMES.items() if secret):
            for value in ("required", "cognito-jwt", "prod/search/api-key", SECRET_ARN, "16000000"):
                assert tc_facts.credential_shape(name, value) is None, (name, value)

    def test_a_format_counts_under_any_name(self) -> None:
        token = "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB"
        for name in NAMES:
            assert tc_facts.credential_shape(name, token) is CredentialShape.GITHUB_TOKEN

    def test_opaque_material(self) -> None:
        opaque = tc_facts.is_opaque_material
        assert opaque("x9Lk" + "2mPq7RsT4uVw8YzA1bC3dE5fG6hJ0kLmNoPq")
        assert opaque("0123456789abcdef0123456789abcdef")
        assert opaque("dXNlcjpwYXNzd29yZDEyMzQ1Ng==")
        assert not opaque("x9Lk2mPq7RsT4uV")  # fifteen characters
        assert opaque("x9Lk2mPq7RsT4uVw")  # sixteen
        assert not opaque("AbCdEfGhIjKlMnOpQrStUvWx")  # no digit
        assert not opaque("1234567890123456789012")  # no letter
        assert not opaque("aaaaaaaa11111111aaaaaaaa")  # two different characters
        assert not opaque("x9Lk2mPq 7RsT4uVw8YzA1bC3")  # white space
        assert not opaque("/run/secrets/database/primary1")  # a path
        assert not opaque("orders.cluster-abc123.us-east-1.rds.amazonaws.com")  # a host name
        assert not opaque("my-app-secret-1a2b3c4d5e6f")  # a name with a short suffix
        assert not opaque("i-0123456789abcdef0")  # an instance id
        assert not opaque("x" * 5 + "9" * 5 + "Lk2mPq7RsT4uVw8Y" * 600)  # past the length cap
        assert tc_facts.MIN_OPAQUE_CHARS == 16 and tc_facts.MIN_OPAQUE_ENTROPY == 3.0

    def test_low_entropy_material_is_not_opaque(self, monkeypatch: pytest.MonkeyPatch) -> None:
        value = "0123456789abcdef0123456789abcdef"  # four bits per character
        assert tc_facts.is_opaque_material(value)
        monkeypatch.setattr(tc_facts, "MIN_OPAQUE_ENTROPY", 4.1)
        assert not tc_facts.is_opaque_material(value)

    def test_only_the_first_part_of_a_long_value_is_looked_at(self) -> None:
        token = "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB"
        padding = "word " * (tc_facts.MAX_ENV_VALUE_CHARS // 5)
        assert tc_facts.credential_format(padding[:100] + token) is CredentialShape.GITHUB_TOKEN
        assert tc_facts.credential_format(padding + token) is None
        # and of the URLs in a value only the first few
        many = " ".join(f"https://host{n}.example.org/" for n in range(40))
        assert tc_facts.credential_format(many + " postgres://a:Xk29fjq0Zp@db/x") is None
        few = " ".join(f"https://host{n}.example.org/" for n in range(3))
        assert (
            tc_facts.credential_format(few + " postgres://a:Xk29fjq0Zp@db/x")
            is CredentialShape.URL_WITH_PASSWORD
        )

    def test_a_value_that_is_not_text_is_never_a_credential(self) -> None:
        entries: list[tuple[str, EnvValue]] = [("API_KEY", 1234567890123456), ("TOKEN", True)]
        assert tc_facts.literal_secret_env(entries) is TriState.FALSE
        assert tc_facts.literal_secret_env([*entries, ("OTHER", None)]) is TriState.UNKNOWN

    @given(name=_ANY_NAME, value=_NEVER_CREDENTIALS)
    def test_an_arn_a_url_a_number_a_mode_and_a_uuid_are_never_credentials(
        self, name: str, value: str
    ) -> None:
        assert tc_facts.credential_shape(name, value) is None

    @given(name=st.text(max_size=300), value=st.text(max_size=400))
    def test_the_detector_takes_any_text(self, name: str, value: str) -> None:
        found = tc_facts.credential_shape(name, value)
        assert found is None or isinstance(found, CredentialShape)
        assert tc_facts.literal_secret_env([(name, value)]) in (TriState.TRUE, TriState.FALSE)


class TestOpenTrustText:
    """The registry text of ``trust_allows_anyone`` says what the code does with NotAction."""

    @pytest.mark.parametrize(
        ("not_action", "expected"),
        [
            ("sts:AssumeRoleWithSAML", True),
            ("sts:AssumeRole", True),
            ("s3:*", True),
            ("sts:*", False),
            ("*", False),
            (
                [
                    "sts:AssumeRole",
                    "sts:AssumeRoleWithWebIdentity",
                    "sts:AssumeRoleWithSAML",
                ],
                False,
            ),
        ],
    )
    def test_an_allow_with_notaction_counts_when_it_leaves_an_assume_action_open(
        self, not_action: object, expected: bool
    ) -> None:
        statement = {"Effect": "Allow", "Principal": "*", "NotAction": not_action}
        resources = {"Role": cfn_role(AssumeRolePolicyDocument=trust_of(statement))}
        assert role_fact(resources, "Role", "trust_allows_anyone") is expected

    def test_the_registry_text_names_notaction_and_its_two_outcomes(self) -> None:
        text = " ".join(tc_facts.fact("trust_allows_anyone").derivations[0].rule.split())
        assert "An Allow statement written with NotAction counts" in text
        assert "leaves sts:AssumeRole open" in text
        assert "NotAction sts:*, lets nobody in" in text

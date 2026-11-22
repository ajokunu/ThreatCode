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

from threatcode.agentcore import model, snapshots, tc_facts, validators
from threatcode.agentcore.model import Kind
from threatcode.agentcore.tc_facts import (
    FACTS,
    FALSE,
    TRUE,
    Carrier,
    DerivedFact,
    Deriver,
    Dialect,
    FactType,
    Reading,
)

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


def _tampered(monkeypatch: pytest.MonkeyPatch, name: str, change: dict[str, object]) -> None:
    """Replace one entry of the table for the length of a test."""
    table = tuple(
        dataclasses.replace(item, **change) if item.name == name else item for item in FACTS
    )
    monkeypatch.setattr(tc_facts, "FACTS", table)
    monkeypatch.setattr(tc_facts, "_BY_NAME", {item.name: item for item in table})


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
        assert tc_facts.FACT_NAMES == every

    def test_a_fact_is_found_by_its_name_or_its_key(self) -> None:
        entry = tc_facts.fact("inbound_auth")
        assert tc_facts.fact("_tc.inbound_auth") is entry
        assert entry.key == "_tc.inbound_auth"
        with pytest.raises(KeyError):
            tc_facts.fact("_tc.no_such_fact")

    def test_every_name_is_a_plain_key_without_dots(self) -> None:
        for item in FACTS:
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
        for item in FACTS:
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

    def test_the_secret_detector_the_table_names_exists(self) -> None:
        from threatcode.parsers import mcp_config

        rule = tc_facts.fact("has_literal_secret_env").derivations[0].rule
        assert "threatcode.parsers.mcp_config._literal_secret_keys" in rule
        found = mcp_config._literal_secret_keys({"API_KEY": "sk-live-0123456789abcdef"}, "env")
        assert found == ["env:API_KEY"]
        assert mcp_config._literal_secret_keys({"LOG_LEVEL": "debug"}, "env") == []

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

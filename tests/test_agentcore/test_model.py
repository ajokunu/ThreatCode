"""The typed model of AgentCore resources: kinds, the type table, fact values.

The type table is checked against the vendored CloudFormation schemas; the
Terraform names were read from the provider documentation and have no vendored
schema to be checked against yet.
"""

from __future__ import annotations

import dataclasses
import json
import re
from enum import Enum
from typing import Any

import pytest

from threatcode import iam
from threatcode.agentcore import facts, model, snapshots
from threatcode.agentcore.model import (
    FULL_ACCESS_MANAGED_POLICIES,
    RESOURCE_CLASSES,
    RESOURCE_TYPES,
    UNKNOWN,
    IamRoleFacts,
    InboundAuth,
    Kind,
    NetworkMode,
    PolicyEngineMode,
    TriState,
)

AC = "AWS::BedrockAgentCore::"


def _sample(declared: object, position: int = 0) -> Any:
    """A definite value of the type a field declares."""
    if declared is TriState:
        return (TriState.TRUE, TriState.FALSE)[position % 2]
    if isinstance(declared, type) and issubclass(declared, Enum):
        definite = [member for member in declared if member.value != UNKNOWN]
        return definite[position % len(definite)]
    return f"aws_iam_role.sample_{position}"


def _definite(cls: type[model.Resource]) -> model.Resource:
    values = {
        name: _sample(declared, position)
        for position, (name, declared) in enumerate(model.field_types(cls).items())
    }
    return cls(**values)


class TestKindsAndTypes:
    def test_the_table_has_one_row_for_every_kind_but_other(self) -> None:
        assert [row.kind for row in RESOURCE_TYPES] == [k for k in Kind if k is not Kind.OTHER]
        assert len({row.cloudformation for row in RESOURCE_TYPES}) == len(RESOURCE_TYPES)
        assert len({row.terraform for row in RESOURCE_TYPES}) == len(RESOURCE_TYPES)

    def test_every_cloudformation_type_of_the_table_is_in_the_vendored_schemas(self) -> None:
        for row in RESOURCE_TYPES:
            assert snapshots.has_resource_type(row.cloudformation), row.cloudformation

    def test_the_table_covers_the_security_relevant_types_of_the_registry(self) -> None:
        (check,) = facts.fact("cfn.agentcore.security-types").checks
        assert {row.cloudformation for row in RESOURCE_TYPES} == set(check.get("types"))

    def test_the_names_that_do_not_follow_the_generic_scheme(self) -> None:
        assert model.terraform_type(f"{AC}Runtime") == "aws_bedrockagentcore_agent_runtime"
        assert (
            model.terraform_type(f"{AC}RuntimeEndpoint")
            == "aws_bedrockagentcore_agent_runtime_endpoint"
        )
        assert (
            model.terraform_type(f"{AC}CodeInterpreterCustom")
            == "aws_bedrockagentcore_code_interpreter"
        )
        assert model.terraform_type(f"{AC}BrowserCustom") == "aws_bedrockagentcore_browser"
        assert (
            model.terraform_type(f"{AC}OAuth2CredentialProvider")
            == "aws_bedrockagentcore_oauth2_credential_provider"
        )

    def test_terraform_names_cite_the_provider_page_of_the_pinned_release(self) -> None:
        for row in RESOURCE_TYPES:
            assert row.terraform.startswith(model.TERRAFORM_PREFIX)
            page = row.terraform.removeprefix("aws_")
            assert row.terraform_documentation == (
                "https://github.com/hashicorp/terraform-provider-aws/blob/v6.73.0/"
                f"website/docs/r/{page}.html.markdown"
            )
        # the same form the registry's Terraform facts cite
        assert (
            facts.fact("tf.gateway.arguments").source
            == model.resource_type(Kind.GATEWAY).terraform_documentation
        )

    def test_every_vendored_agentcore_type_has_a_kind(self) -> None:
        vendored = [name for name in snapshots.cloudformation_types() if name.startswith(AC)]
        assert len(vendored) == 27
        kinds = [model.kind_of_cloudformation_type(name) for name in vendored]
        assert None not in kinds
        assert kinds.count(Kind.OTHER) == 27 - len(RESOURCE_TYPES)
        assert model.kind_of_cloudformation_type(f"{AC}PaymentManager") is Kind.OTHER

    def test_types_outside_agentcore_have_no_kind(self) -> None:
        for name in ("AWS::IAM::Role", "AWS::Bedrock::Agent", "aws_iam_role", "", None, 7):
            assert model.kind_of_cloudformation_type(name) is None
            assert model.kind_of_terraform_type(name) is None
            assert model.terraform_type(name) is None

    def test_both_dialects_give_the_same_kind(self) -> None:
        for row in RESOURCE_TYPES:
            assert model.kind_of_cloudformation_type(row.cloudformation) is row.kind
            assert model.kind_of_terraform_type(row.terraform) is row.kind
            assert model.resource_type(row.kind) is row
            assert model.terraform_type(row.cloudformation) == row.terraform

    def test_the_generic_conversion_of_a_cloudformation_name_is_not_a_terraform_type(self) -> None:
        # what the generic converter makes of AWS::BedrockAgentCore::Runtime
        assert model.kind_of_terraform_type("aws_bedrockagentcore_runtime") is Kind.OTHER
        assert model.kind_of_terraform_type("aws_bedrockagentcore_agent_runtime") is Kind.RUNTIME
        # a type the table does not list keeps the caller's own conversion
        assert model.terraform_type(f"{AC}PaymentManager") is None
        with pytest.raises(KeyError):
            model.resource_type(Kind.OTHER)

    def test_a_gateway_type_is_a_prefix_of_the_gateway_target_type(self) -> None:
        """Why every rule also tests ``_tc.kind``."""
        gateway = model.resource_type(Kind.GATEWAY).terraform
        target = model.resource_type(Kind.GATEWAY_TARGET).terraform
        assert target.startswith(gateway)

    def test_kind_groups_are_kinds_with_the_properties_they_claim(self) -> None:
        role_property = {
            Kind.RUNTIME: "RoleArn",
            Kind.GATEWAY: "RoleArn",
            Kind.HARNESS: "ExecutionRoleArn",
            Kind.CODE_INTERPRETER: "ExecutionRoleArn",
            Kind.BROWSER: "ExecutionRoleArn",
            Kind.MEMORY: "MemoryExecutionRoleArn",
        }
        assert set(model.EXECUTION_ROLE_KINDS) == set(role_property)
        for kind, name in role_property.items():
            type_name = model.resource_type(kind).cloudformation
            assert snapshots.has_property(type_name, name)
        # no other kind of the table names a role of its own
        for row in RESOURCE_TYPES:
            if row.kind not in role_property:
                for name in set(role_property.values()):
                    assert not snapshots.has_property(row.cloudformation, name), row.kind
        for kind in model.OPTIONAL_ROLE_KINDS:
            required = snapshots.required_properties(model.resource_type(kind).cloudformation)
            assert "ExecutionRoleArn" not in required
        for kind in model.AGENT_KINDS:
            required = snapshots.required_properties(model.resource_type(kind).cloudformation)
            assert role_property[kind] in required
        assert set(model.OPTIONAL_ROLE_KINDS) | set(model.AGENT_KINDS) == set(model.MICROVM_KINDS)


class TestTriState:
    def test_of_and_as_property(self) -> None:
        assert TriState.of(True) is TriState.TRUE
        assert TriState.of(False) is TriState.FALSE
        assert TriState.of(None) is TriState.UNKNOWN
        assert TriState.TRUE.as_property() is True
        assert TriState.FALSE.as_property() is False
        assert TriState.UNKNOWN.as_property() == "unknown"
        assert TriState.TRUE.definite and TriState.FALSE.definite
        assert not TriState.UNKNOWN.definite

    @pytest.mark.parametrize(
        "stored", ["unknown", "true", "false", "", None, 0, 1, "yes", [], {}, TriState.TRUE]
    )
    def test_only_the_two_booleans_are_definite(self, stored: object) -> None:
        assert TriState.from_property(stored) is TriState.UNKNOWN

    def test_reading_back_what_was_stored(self) -> None:
        for member in TriState:
            assert TriState.from_property(member.as_property()) is member

    def test_it_has_no_truth_value(self) -> None:
        for member in TriState:
            with pytest.raises(TypeError, match="three values"):
                bool(member)
        with pytest.raises(TypeError):
            if TriState.UNKNOWN:  # the mistake this guards against
                pass

    def test_a_member_written_into_the_properties_as_it_is_fails_to_serialize(self) -> None:
        with pytest.raises(TypeError):
            json.dumps({"_tc": {"debug_exceptions": TriState.TRUE}})


class TestFactValues:
    def test_every_fact_enum_has_an_unknown_and_lower_case_values(self) -> None:
        enums = {
            declared
            for cls in RESOURCE_CLASSES.values()
            for declared in model.field_types(cls).values()
            if isinstance(declared, type)
            and issubclass(declared, Enum)
            and declared is not TriState
        }
        assert {e.__name__ for e in enums} == {
            "InboundAuth",
            "NetworkMode",
            "PolicyEngineMode",
            "EnforcementMode",
            "TargetKind",
            "CredentialProviderType",
        }
        for enum in enums:
            values = [member.value for member in enum]
            assert UNKNOWN in values, enum
            assert all(re.fullmatch(r"[a-z][a-z0-9_]*", value) for value in values), enum

    def test_enum_values_are_the_schema_values_in_lower_case(self) -> None:
        def schema(type_name: str, path: str) -> set[str]:
            return {str(v).lower() for v in snapshots.enum_values(f"{AC}{type_name}", path) or ()}

        assert schema("Gateway", "AuthorizerType") == {
            m.value for m in InboundAuth if m is not InboundAuth.UNKNOWN
        }
        modes = schema("CodeInterpreterCustom", "NetworkConfiguration.NetworkMode")
        assert modes == {m.value for m in NetworkMode if m is not NetworkMode.UNKNOWN}
        assert schema("Gateway", "PolicyEngineConfiguration.Mode") | {"none"} == {
            m.value for m in PolicyEngineMode if m is not PolicyEngineMode.UNKNOWN
        }
        assert schema("Policy", "EnforcementMode") == {"active", "log_only"}
        assert schema(
            "GatewayTarget", "CredentialProviderConfigurations.*.CredentialProviderType"
        ) | {"none"} == {
            m.value
            for m in model.CredentialProviderType
            if m is not model.CredentialProviderType.UNKNOWN
        }


class TestNormalizedForm:
    def test_there_is_one_class_per_kind(self) -> None:
        assert set(RESOURCE_CLASSES) == set(Kind)
        for kind, cls in RESOURCE_CLASSES.items():
            assert cls.KIND is kind
            assert dataclasses.is_dataclass(cls)
            assert cls.__dataclass_params__.frozen  # type: ignore[attr-defined]

    @pytest.mark.parametrize("kind", list(Kind))
    def test_facts_round_trip_through_the_properties(self, kind: Kind) -> None:
        resource = _definite(RESOURCE_CLASSES[kind])
        stored = resource.to_facts()
        assert stored["kind"] == kind.value
        assert set(stored) == {"kind", *model.field_types(type(resource))}
        # what is stored is plain JSON: booleans and strings
        assert json.loads(json.dumps(stored)) == stored
        assert all(isinstance(value, (bool, str)) for value in stored.values())
        assert model.resource_from_facts(stored) == resource
        assert model.facts_of({"Name": "x", "_tc": stored}) == stored
        assert model.kind_of_facts(stored) is kind

    @pytest.mark.parametrize("kind", list(Kind))
    def test_missing_and_unknown_values_read_as_unknown(self, kind: Kind) -> None:
        cls = RESOURCE_CLASSES[kind]
        bare = model.resource_from_facts({"kind": kind.value})
        assert type(bare) is cls
        stored = bare.to_facts()
        assert all(value == UNKNOWN for name, value in stored.items() if name != "kind")
        odd = {name: "a-value-from-a-later-release" for name in model.field_types(cls)}
        from_later = model.resource_from_facts({"kind": kind.value, **odd})
        assert type(from_later) is cls
        for name, declared in model.field_types(cls).items():
            value = getattr(from_later, name)
            if declared is TriState:
                assert value is TriState.UNKNOWN
            elif isinstance(declared, type):
                assert value.value == UNKNOWN
            else:
                assert value == "a-value-from-a-later-release"  # a reference is free text

    def test_a_definite_gateway_as_it_is_stored(self) -> None:
        gateway = model.Gateway(
            inbound_auth=InboundAuth.NONE,
            jwt_issuer_only=TriState.FALSE,
            policy_engine_mode=PolicyEngineMode.LOG_ONLY,
            policy_engine=None,
            debug_exceptions=TriState.UNKNOWN,
            uses_customer_managed_key=TriState.TRUE,
            execution_role="aws_iam_role.gateway",
        )
        assert gateway.to_facts() == {
            "kind": "gateway",
            "inbound_auth": "none",
            "jwt_issuer_only": False,
            "policy_engine_mode": "log_only",
            "policy_engine": "unknown",
            "debug_exceptions": "unknown",
            "uses_customer_managed_key": True,
            "execution_role": "aws_iam_role.gateway",
        }

    def test_properties_without_facts_have_no_normalized_form(self) -> None:
        for properties in ({}, {"_tc": "not a mapping"}, {"_tc": {}}, None, []):
            assert model.resource_from_facts(model.facts_of(properties)) is None
        assert model.kind_of_facts({"kind": "a-kind-from-a-later-release"}) is None
        assert model.resource_from_facts({"kind": 7}) is None

    def test_an_empty_reference_is_refused_when_written(self) -> None:
        with pytest.raises(TypeError, match="not a fact value"):
            model.RuntimeEndpoint(runtime="").to_facts()

    def test_role_facts_round_trip_and_carry_no_kind(self) -> None:
        role = IamRoleFacts(
            is_agentcore_execution_role=TriState.TRUE,
            trust_has_source_condition=TriState.FALSE,
            grants_all_agentcore_actions=TriState.UNKNOWN,
            allows_user_id_token=TriState.TRUE,
            attaches_full_access_policy=TriState.FALSE,
            shared_by_agentcore_resources=TriState.UNKNOWN,
        )
        stored = role.to_facts()
        assert "kind" not in stored
        assert stored["is_agentcore_execution_role"] is True
        assert stored["grants_all_agentcore_actions"] == "unknown"
        assert model.role_facts_from(stored) == role
        assert model.role_facts_from({}) is None
        assert model.role_facts_from(None) is None
        # an AgentCore resource is not a role, and a role is not an AgentCore resource
        assert model.resource_from_facts(stored) is None


def _sample_arn(arn_format: str) -> str:
    known = arn_format.replace("${Partition}", "aws").replace("${Region}", "us-east-1")
    return re.sub(r"\$\{[A-Za-z]+\}", "x", known.replace("${Account}", "123456789012"))


def _allows_every_scoped_agentcore_action(policy_name: str) -> bool:
    document = snapshots.managed_policy(policy_name).policy
    assert document is not None
    policies = iam.PolicySet(identity=(iam.load_policy(document.document),))
    for action in snapshots.iam_actions("bedrock-agentcore"):
        for arn_format in snapshots.action_scope(action.qualified_name).arn_formats:
            if not iam.decide(policies, action.qualified_name, _sample_arn(arn_format)).must:
                return False
    return True


class TestFullAccessManagedPolicies:
    def test_each_listed_policy_allows_every_agentcore_action_that_takes_a_resource(self) -> None:
        for name in FULL_ACCESS_MANAGED_POLICIES:
            lookup = snapshots.managed_policy(name)
            assert lookup.status is snapshots.ManagedPolicyStatus.VENDORED, name
            assert lookup.has_deny is False, name
            assert _allows_every_scoped_agentcore_action(name), name

    def test_no_other_vendored_policy_does(self) -> None:
        others = set(snapshots.vendored_managed_policies()) - set(FULL_ACCESS_MANAGED_POLICIES)
        assert len(others) > 30
        assert [
            name for name in sorted(others) if _allows_every_scoped_agentcore_action(name)
        ] == []

    def test_the_registry_fact_names_the_agentcore_policy(self) -> None:
        names = {check.get("name") for check in facts.fact("aws.managed.full-access").checks}
        assert {"BedrockAgentCoreFullAccess", "AdministratorAccess"} <= names
        assert names <= set(FULL_ACCESS_MANAGED_POLICIES)


class TestKeysTheModelHasNoFieldFor:
    """Facts other modules write under ``_tc`` pass the readers without changing them."""

    OTHER = {
        "grants_all_actions": True,
        "trust_allows_anyone": True,
        "normalization_problem": "the properties are not a mapping",
    }

    def test_a_resource_is_read_the_same_with_and_without_them(self) -> None:
        stored = {"kind": "gateway", "inbound_auth": "none", "debug_exceptions": True}
        plain = model.resource_from_facts(stored)
        assert isinstance(plain, model.Gateway)
        assert model.resource_from_facts({**stored, **self.OTHER}) == plain
        assert not set(self.OTHER) & set(plain.to_facts())

    def test_role_facts_are_read_the_same_with_and_without_them(self) -> None:
        stored = {"is_agentcore_execution_role": True, "allows_user_id_token": "unknown"}
        plain = model.role_facts_from(stored)
        assert plain is not None
        assert model.role_facts_from({**stored, **self.OTHER}) == plain
        assert not set(self.OTHER) & set(plain.to_facts())
        # the two facts of the general IAM rules alone do not make a role an AgentCore role
        assert model.role_facts_from({"trust_allows_anyone": True}) is None

    def test_the_model_says_the_reserved_key_is_computed(self) -> None:
        text = " ".join((model.__doc__ or "").split())
        assert "``_tc`` is reserved: it is always computed and never read from the input" in text
        assert "tc_facts.OTHER_FACTS" in text


class TestFieldTypes:
    def test_the_types_of_a_class_are_worked_out_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Reading a resource back does not resolve the annotations of its class again."""
        resolved: list[type] = []
        real = model.typing.get_type_hints

        def counting(cls: type) -> dict[str, Any]:
            resolved.append(cls)
            return real(cls)

        monkeypatch.setattr(model.typing, "get_type_hints", counting)
        monkeypatch.setattr(model, "_FIELD_TYPES", {})

        for _ in range(3):
            assert isinstance(model.resource_from_facts({"kind": "runtime"}), model.Runtime)
            assert model.role_facts_from({"is_agentcore_execution_role": True}) is not None
            model.field_types(model.Runtime)

        assert resolved == [model.Runtime, IamRoleFacts]

    def test_a_caller_gets_a_mapping_of_its_own(self) -> None:
        first = model.field_types(model.Gateway)
        first.clear()

        assert "inbound_auth" in model.field_types(model.Gateway)

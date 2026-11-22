"""The identity table and ``attribute_shape``: what an attribute of a resource is for IAM."""

from __future__ import annotations

import re

import pytest

from threatcode.agentcore import snapshots, validators
from threatcode.iam import identity
from threatcode.iam.identity import IDENTITIES, Identity
from threatcode.iam.roles import (
    ARN,
    ID,
    NAME,
    OBJECT,
    REF,
    AttributeShape,
    attribute_shape,
    written_attribute,
)
from threatcode.ir.values import Access
from threatcode.parsers.cloudformation import _cfn_to_terraform_type

ROWS = [pytest.param(row, id=row.cloudformation) for row in IDENTITIES]
CANONICAL = {ARN, ID, NAME}


def _colons_in_pattern(pattern: str) -> int:
    """The colons a regular expression of the schemas requires of the text it matches."""
    without_classes = re.sub(r"\[[^\]]*\]", "", pattern)
    return without_classes.replace("(?:", "(").count(":")


class TestTheTable:
    @pytest.mark.parametrize("row", ROWS)
    def test_a_template_node_carries_one_of_the_types_the_row_lists(self, row: Identity) -> None:
        """The parser converts the type name; the row must know what comes out."""
        assert _cfn_to_terraform_type(row.cloudformation) in row.template_types

    @pytest.mark.parametrize("row", ROWS)
    def test_an_agentcore_row_also_lists_the_terraform_type_for_a_template_node(
        self, row: Identity
    ) -> None:
        """The normalizer gives a template node the Terraform type once it knows the kind."""
        if row.is_agentcore and row.terraform:
            assert row.terraform in row.template_types
        if not row.is_agentcore:
            assert row.template_types == (_cfn_to_terraform_type(row.cloudformation),)

    def test_every_getatt_name_is_a_property_of_the_vendored_schema(self) -> None:
        rows = [
            validators.SchemaRow(row.cloudformation, name, where="identity table")
            for row in IDENTITIES
            for name, _ in row.getatt
        ]

        assert validators.check_schema_rows(rows) == []

    @pytest.mark.parametrize("row", ROWS)
    def test_every_getatt_name_is_one_getatt_returns(self, row: Identity) -> None:
        offered = set(snapshots.getatt_attributes(row.cloudformation)) | set(
            snapshots.ref_returns(row.cloudformation)
        )

        assert {name for name, _ in row.getatt} <= offered

    @pytest.mark.parametrize("row", ROWS)
    def test_ref_is_what_the_schema_says_ref_returns(self, row: Identity) -> None:
        values = snapshots.return_values(row.cloudformation)
        unsettled = values.ref_sources_agree is False

        assert (row.ref == REF) is unsettled
        if len(values.ref_properties) != 1:
            assert row.ref == ""
            return
        name = values.ref_properties[0]
        listed = row.getatt_attribute(name)
        if listed is not None and not unsettled:
            assert row.ref == listed
        if row.ref == ARN:
            assert name.endswith("Arn") or row.cloudformation == "AWS::SecretsManager::Secret"
        if row.ref == NAME:
            assert name.endswith("Name")
        if row.ref == ID:
            assert name.endswith(("Id", "Identifier"))

    @pytest.mark.parametrize("row", ROWS)
    def test_the_colon_count_is_that_of_the_schema_pattern(self, row: Identity) -> None:
        for name, canonical in row.getatt:
            info = snapshots.property_info(row.cloudformation, name)
            assert info is not None
            if info.pattern is not None:
                assert _colons_in_pattern(info.pattern) == row.colons(canonical), name

    @pytest.mark.parametrize("row", ROWS)
    def test_the_colon_count_is_that_of_the_arn_format_of_the_service_reference(
        self, row: Identity
    ) -> None:
        if row.arn_colons is None:
            assert row.iam_resource == ""
            return
        service, _, name = row.iam_resource.partition(":")
        found = snapshots.iam_resource_type(service, name)

        assert found is not None, row.iam_resource
        assert {text.count(":") for text in found.arn_formats} == {row.arn_colons}

    @pytest.mark.parametrize("row", ROWS)
    def test_a_row_names_only_the_three_canonical_attributes(self, row: Identity) -> None:
        named = {canonical for _, canonical in (*row.getatt, *row.attributes)}

        assert named <= CANONICAL
        assert row.ref in CANONICAL | {REF, ""}
        if row.arn_colons is None:
            assert ARN not in named
            assert row.ref != ARN
        else:
            assert row.arn_colons in (5, 6)

    def test_the_arn_of_a_lambda_function_and_of_a_secret_has_six_colons(self) -> None:
        assert "arn:aws:lambda:us-east-1:123456789012:function:name".count(":") == 6
        assert "arn:aws:secretsmanager:us-east-1:123456789012:secret:name-AbCdEf".count(":") == 6
        assert identity.plan_identity("aws_lambda_function").arn_colons == 6  # type: ignore[union-attr]
        assert identity.plan_identity("aws_secretsmanager_secret").arn_colons == 6  # type: ignore[union-attr]

    def test_the_table_covers_roles_policies_targets_and_every_agentcore_kind(self) -> None:
        listed = {row.cloudformation for row in IDENTITIES}

        assert {
            "AWS::IAM::Role",
            "AWS::IAM::ManagedPolicy",
            "AWS::IAM::Policy",
            "AWS::IAM::RolePolicy",
            "AWS::Lambda::Function",
            "AWS::SecretsManager::Secret",
            "AWS::ECR::Repository",
            "AWS::S3::Bucket",
            "AWS::DynamoDB::Table",
        } <= listed
        kinds = [
            "Runtime",
            "RuntimeEndpoint",
            "Harness",
            "Gateway",
            "GatewayTarget",
            "CodeInterpreterCustom",
            "BrowserCustom",
            "Memory",
            "PolicyEngine",
            "Policy",
            "ResourcePolicy",
            "WorkloadIdentity",
            "OAuth2CredentialProvider",
            "ApiKeyCredentialProvider",
        ]
        assert {f"AWS::BedrockAgentCore::{kind}" for kind in kinds} <= listed

    def test_one_type_that_differs_between_the_dialects_has_no_arn_without_one(self) -> None:
        """aws_iam_policy is a managed policy in a plan and an inline policy in a template."""
        assert identity.plan_identity("aws_iam_policy").arn_colons == 5  # type: ignore[union-attr]
        assert identity.template_identity("aws_iam_policy").arn_colons is None  # type: ignore[union-attr]
        assert identity.arn_colons_of("aws_iam_policy") is None
        assert identity.arn_colons_of("aws_iam_role") == 5
        assert identity.arn_colons_of("aws_iam_managed_policy") == 5
        assert identity.arn_colons_of("aws_bedrockagentcore_gateway_target") is None
        assert identity.arn_colons_of("aws_instance") is None


class TestTheTableAgainstTheOtherStreams:
    """Checks that turn on once the typed model and the capability catalog are merged."""

    def test_every_kind_of_the_typed_model_has_a_row_under_both_of_its_types(self) -> None:
        model = pytest.importorskip("threatcode.agentcore.model")

        for names in model.RESOURCE_TYPES:
            row = identity.template_identity(names.terraform)
            assert row is not None, names
            assert row.cloudformation == names.cloudformation
            assert identity.plan_identity(names.terraform) is row

    def test_every_target_of_the_capability_catalog_has_a_row(self) -> None:
        capabilities = pytest.importorskip("threatcode.agentcore.capabilities")

        listed = {row.cloudformation for row in IDENTITIES}
        plan_types = {row.terraform for row in IDENTITIES}
        for capability in capabilities.CAPABILITIES:
            for target in capability.targets:
                cloudformation, terraform = target.declared_as
                if cloudformation:
                    assert cloudformation in listed, (capability.id, cloudformation)
                if terraform:
                    assert terraform in plan_types, (capability.id, terraform)


def shape(canonical: str, literal: bool, colons: int | None) -> AttributeShape:
    return AttributeShape(canonical, literal, colons)


SHAPES = [
    # rule 1, CloudFormation: the table knows the attribute
    ("aws_iam_role", Access.REF, "", shape(NAME, True, 0)),
    ("aws_iam_role", Access.GET_ATT, "Arn", shape(ARN, True, 5)),
    ("aws_iam_role", Access.GET_ATT, "RoleId", shape(ID, True, 0)),
    ("aws_iam_managed_policy", Access.REF, "", shape(ARN, True, 5)),
    ("aws_iam_policy", Access.REF, "", shape(ID, True, 0)),
    ("aws_lambda_function", Access.GET_ATT, "Arn", shape(ARN, True, 6)),
    ("aws_lambda_function", Access.REF, "", shape(NAME, True, 0)),
    ("aws_secretsmanager_secret", Access.REF, "", shape(ARN, True, 6)),
    ("aws_secretsmanager_secret", Access.GET_ATT, "Id", shape(ARN, True, 6)),
    ("aws_s3_bucket", Access.REF, "", shape(NAME, True, 0)),
    ("aws_bedrockagentcore_memory", Access.REF, "", shape(ARN, True, 5)),
    ("aws_bedrockagentcore_memory", Access.GET_ATT, "MemoryArn", shape(ARN, True, 5)),
    ("aws_bedrockagentcore_memory", Access.GET_ATT, "MemoryId", shape(ID, True, 0)),
    ("aws_bedrockagentcore_gateway", Access.REF, "", shape(ID, True, 0)),
    ("aws_bedrockagentcore_runtime", Access.GET_ATT, "AgentRuntimeArn", shape(ARN, True, 5)),
    # the same template node once the normalizer has given it the Terraform type
    ("aws_bedrockagentcore_agent_runtime", Access.GET_ATT, "AgentRuntimeArn", shape(ARN, True, 5)),
    ("aws_bedrockagentcore_agent_runtime", Access.GET_ATT, "AgentRuntimeId", shape(ID, True, 0)),
    # rule 1, Terraform
    ("aws_iam_role", Access.ATTRIBUTE, "arn", shape(ARN, True, 5)),
    ("aws_iam_role", Access.ATTRIBUTE, "name", shape(NAME, True, 0)),
    ("aws_iam_role", Access.ATTRIBUTE, "id", shape(NAME, True, 0)),
    ("aws_iam_role", Access.ATTRIBUTE, "unique_id", shape(ID, True, 0)),
    ("aws_iam_policy", Access.ATTRIBUTE, "arn", shape(ARN, True, 5)),
    ("aws_iam_policy", Access.ATTRIBUTE, "id", shape(ARN, True, 5)),
    ("aws_lambda_function", Access.ATTRIBUTE, "arn", shape(ARN, True, 6)),
    ("aws_secretsmanager_secret", Access.ATTRIBUTE, "id", shape(ARN, True, 6)),
    ("aws_bedrockagentcore_memory", Access.ATTRIBUTE, "arn", shape(ARN, True, 5)),
    ("aws_bedrockagentcore_memory", Access.ATTRIBUTE, "id", shape(ID, True, 0)),
    (
        "aws_bedrockagentcore_agent_runtime",
        Access.ATTRIBUTE,
        "agent_runtime_arn",
        shape(ARN, True, 5),
    ),
    (
        "aws_bedrockagentcore_agent_runtime",
        Access.ATTRIBUTE,
        "agent_runtime_id",
        shape(ID, True, 0),
    ),
    # rule 2: a Ref that is the id or the ARN, both generated by AWS
    ("aws_bedrockagentcore_runtime", Access.REF, "", shape(REF, True, None)),
    ("aws_bedrockagentcore_agent_runtime", Access.REF, "", shape(REF, True, None)),
    ("aws_bedrockagentcore_code_interpreter_custom", Access.REF, "", shape(REF, True, None)),
    ("aws_bedrockagentcore_browser_custom", Access.REF, "", shape(REF, True, None)),
    # rule 3: the ARN of any other AWS resource
    ("aws_sqs_queue", Access.GET_ATT, "Arn", shape(ARN, True, None)),
    ("aws_sqs_queue", Access.ATTRIBUTE, "arn", shape(ARN, True, None)),
    ("aws_bedrockagentcore_runtime", Access.GET_ATT, "Arn", shape(ARN, True, 5)),
    # rule 4: a Terraform read that does not name the attribute
    ("aws_iam_role", Access.OBJECT, "", shape(OBJECT, False, None)),
    ("aws_sqs_queue", Access.OBJECT, "", shape(OBJECT, False, None)),
    ("null_resource", Access.OBJECT, "", shape(OBJECT, False, None)),
    # rule 5: everything else promises nothing
    ("aws_ssm_parameter", Access.GET_ATT, "Value", shape(written_attribute("Value"), False, None)),
    ("aws_ssm_parameter", Access.REF, "", shape(REF, False, None)),
    ("aws_sqs_queue", Access.REF, "", shape(REF, False, None)),
    ("aws_sqs_queue", Access.ATTRIBUTE, "url", shape(written_attribute("url"), False, None)),
    ("aws_iam_role", Access.ATTRIBUTE, "path", shape(written_attribute("path"), False, None)),
    ("aws_iam_role", Access.GET_ATT, "arn", shape(written_attribute("arn"), False, None)),
    ("custom_thing", Access.GET_ATT, "Arn", shape(written_attribute("Arn"), False, None)),
    ("random_pet", Access.ATTRIBUTE, "arn", shape(written_attribute("arn"), False, None)),
    # a Ref of several values, and a Ref that is the ARN of another resource
    ("aws_bedrockagentcore_gateway_target", Access.REF, "", shape(REF, False, None)),
    ("aws_bedrockagentcore_resource_policy", Access.REF, "", shape(REF, False, None)),
    # a resource that has no ARN gets none from rule 3
    (
        "aws_bedrockagentcore_gateway_target",
        Access.GET_ATT,
        "Arn",
        shape(written_attribute("Arn"), False, None),
    ),
    ("aws_iam_role_policy", Access.ATTRIBUTE, "arn", shape(written_attribute("arn"), False, None)),
    # an Arn that is not text AWS constrains
    (
        "aws_cloudformation_custom_resource",
        Access.GET_ATT,
        "Arn",
        shape(written_attribute("Arn"), False, None),
    ),
    ("aws_logs_log_group", Access.GET_ATT, "Arn", shape(written_attribute("Arn"), False, None)),
    ("aws_s3_object", Access.ATTRIBUTE, "arn", shape(written_attribute("arn"), False, None)),
]


class TestAttributeShape:
    @pytest.mark.parametrize(("resource_type", "access", "attribute", "expected"), SHAPES)
    def test_the_shape_of_an_attribute(
        self, resource_type: str, access: Access, attribute: str, expected: AttributeShape
    ) -> None:
        assert attribute_shape(resource_type, access, attribute) == expected

    @pytest.mark.parametrize("access", list(Access))
    @pytest.mark.parametrize("resource_type", ["", "aws_", "x" * 3000, "AWS::IAM::Role", "\x00"])
    def test_a_type_nobody_knows_never_raises_and_promises_nothing(
        self, resource_type: str, access: Access
    ) -> None:
        found = attribute_shape(resource_type, access, "anything")

        assert not found.literal
        assert found.colons is None

    def test_every_attribute_a_row_lists_is_literal_and_no_other_is(self) -> None:
        """What is not one of the canonical attributes may be text a person typed."""
        for row in IDENTITIES:
            cases = [
                (kind, Access.GET_ATT, name)
                for kind in row.template_types
                for name, _ in row.getatt
            ]
            cases += [(row.terraform, Access.ATTRIBUTE, name) for name, _ in row.attributes]
            for resource_type, access, attribute in cases:
                found = attribute_shape(resource_type, access, attribute)
                assert found.literal and found.canonical in CANONICAL, (resource_type, attribute)
                assert found.colons is not None
            for kind in (*row.template_types, row.terraform):
                unknown = attribute_shape(kind, Access.GET_ATT, "NoSuchAttribute")
                assert not unknown.literal
                assert unknown.canonical == written_attribute("NoSuchAttribute")

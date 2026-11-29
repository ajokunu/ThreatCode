"""The allowlist: its specs, its parameter rules and its drift against botocore's model."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

import pytest

from tests.test_collector.botocore_support import (
    is_sensitive,
    paginators,
    require_botocore,
    service_model,
)
from threatcode.agentcore import snapshots
from threatcode.agentcore.collector import allowlist
from threatcode.agentcore.collector.allowlist import (
    ABSENT_CODES_NOT_MODELED,
    ALLOWLIST,
    DENIED_CODES,
    IAM_PREFIX,
    KEPT_SENSITIVE,
    LAMBDA_FUNCTION_ARN,
    NAMES_NEVER_KEPT,
    RESOURCE_NAMES,
    SECRET_BEARING,
    THROTTLING_CODES,
    AllowlistError,
    Arn,
    Fixed,
    Keep,
    LeafKind,
    Matching,
    PageSize,
    PageToken,
    Scope,
    compile_keep,
    leaf_paths,
    spec_for,
)

SPECS = sorted(ALLOWLIST.values(), key=lambda spec: spec.key)
IDS = [f"{spec.service}.{spec.operation}" for spec in SPECS]
CANARY = "CANARY-7f3a"

# Members that can hold a secret, personal data or free text written by a person. None
# may appear anywhere on a keep path; each was seen in botocore 1.44.11's models.
NEVER_KEPT = frozenset(
    {
        "description",
        "Description",
        "systemPrompt",
        "summarizationSystemPrompt",
        "inlinePayload",
        "toolSchema",
        "inputSchema",
        "customParameters",
        "authorizationData",
        "headers",
        "url",
        "apiBase",
        "additionalParams",
        "discoveryUrl",
        "endpoint",
        "gatewayUrl",
        "staticQueryParameters",
        "tags",
        "Tags",
        "statusReasons",
        "failureReason",
        "actorId",
        "skills",
        "strategies",
        "instructions",
        "Owner",
        "UserDetailList",
        "GroupDetailList",
        "InstanceProfileList",
        "RoleLastUsed",
        "ImageConfigResponse",
        "matchValueString",
        "matchValueStringList",
        "advertisedScopeMapping",
        "parameterValues",
        "defaultReturnUrl",
        "scopes",
        "credentialParameterName",
        "credentialPrefix",
        "ExternalSecretRotationMetadata",
    }
)
# The environment maps (amendment A4): reached only by an ENVIRONMENT entry that ends at
# the map, whose values are kept only when they equal a resource name of the run
ENVIRONMENT_MEMBERS = frozenset({"environmentVariables", "Environment", "Variables"})
ENVIRONMENT_MAPS = frozenset({"environmentVariables", "Variables"})
PAGING_OUTPUT = frozenset(
    {"nextToken", "NextToken", "Marker", "ContinuationToken", "LastEvaluatedTableName"}
)


def segments(path: str) -> list[str]:
    return [segment.removesuffix("[]") for segment in path.split(".")]


class TestTable:
    def test_specs_are_keyed_by_botocore_service_and_operation(self) -> None:
        assert all(ALLOWLIST[spec.key] is spec for spec in SPECS)
        assert set(IAM_PREFIX) == {spec.service for spec in SPECS}
        # The same operation name in two services is two specs
        assert ("iam", "GetPolicy") in ALLOWLIST
        assert ("secretsmanager", "GetResourcePolicy") in ALLOWLIST
        assert ("dynamodb", "GetResourcePolicy") in ALLOWLIST
        assert ("bedrock-agentcore-control", "GetResourcePolicy") in ALLOWLIST

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_iam_actions_are_those_the_vendored_reference_names(
        self, spec: allowlist.OperationSpec
    ) -> None:
        operation = snapshots.iam_operation(IAM_PREFIX[spec.service], spec.operation)
        assert operation is not None, "the IAM reference does not list the operation"
        assert operation.actions_published
        assert tuple(sorted(spec.iam_actions)) == operation.action_names

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_every_keep_entry_is_one_leaf_of_the_tree(self, spec: allowlist.OperationSpec) -> None:
        paths = dict(leaf_paths(spec.tree))
        assert sorted(paths) == sorted(entry.path for entry in spec.keep)
        for entry in spec.keep:
            assert paths[entry.path].kind is entry.kind

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_no_keep_path_crosses_a_member_that_can_hold_free_text(
        self, spec: allowlist.OperationSpec
    ) -> None:
        for entry in spec.keep:
            assert not set(segments(entry.path)) & NEVER_KEPT, entry.path
            assert not set(segments(entry.path)) & PAGING_OUTPUT, entry.path

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_an_environment_is_reached_only_as_a_map_of_its_own_kind(
        self, spec: allowlist.OperationSpec
    ) -> None:
        for entry in spec.keep:
            crossed = set(segments(entry.path)) & ENVIRONMENT_MEMBERS
            if entry.kind is LeafKind.ENVIRONMENT or crossed:
                assert entry.kind is LeafKind.ENVIRONMENT, entry.path
                assert segments(entry.path)[-1] in ENVIRONMENT_MAPS, entry.path
                assert "[]" not in entry.path, entry.path
                assert spec.key in SECRET_BEARING, entry.path

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_every_spec_says_why(self, spec: allowlist.OperationSpec) -> None:
        assert len(spec.reason) > 20

    def test_secret_bearing_operations_keep_their_environment_only_as_a_map(self) -> None:
        assert SECRET_BEARING <= set(ALLOWLIST)
        for key in SECRET_BEARING:
            maps = [e for e in ALLOWLIST[key].keep if e.kind is LeafKind.ENVIRONMENT]
            assert len(maps) == 1, key
            for entry in ALLOWLIST[key].keep:
                if entry.kind is LeafKind.ENVIRONMENT:
                    continue
                assert "nvironment" not in entry.path.replace("environmentArtifact", "").replace(
                    "environment.agentCoreRuntimeEnvironment", ""
                )

    def test_kept_sensitive_members_are_checked_names_or_environment_maps(self) -> None:
        for (service, operation, path), reason in KEPT_SENSITIVE.items():
            (entry,) = [e for e in spec_for(service, operation).keep if e.path == path]
            if entry.kind is LeafKind.ENVIRONMENT:
                assert (service, operation) in SECRET_BEARING
            else:
                assert entry.kind is LeafKind.NAME_IN_ARN
                assert entry.arn_sibling is not None
            assert reason
        maps = {
            (spec.service, spec.operation, entry.path)
            for spec in SPECS
            for entry in spec.keep
            if entry.kind is LeafKind.ENVIRONMENT
        }
        assert maps <= set(KEPT_SENSITIVE)

    def test_resource_names_are_kept_names_ids_and_arns(self) -> None:
        for key, paths in RESOURCE_NAMES.items():
            leaves = dict(leaf_paths(ALLOWLIST[key].tree))
            for path in paths:
                assert leaves[path].kind in (LeafKind.ARN, LeafKind.ID, LeafKind.NAME_IN_ARN)

    def test_versions_regions_models_and_named_roles_are_no_resource_names(self) -> None:
        # A value equal to one of these is no name of a resource collected: "1", a
        # Region, a model id, the role a resource names
        not_names = ("Version", "VersionId", "Region", "modelId", "qualifier", "Role", "RoleArn")
        for paths in RESOURCE_NAMES.values():
            for path in paths:
                last = segments(path)[-1]
                assert not any(last.endswith(word) or last == word for word in not_names), path
                assert not last.lower().endswith("rolearn"), path

    def test_every_operation_that_lists_or_gets_a_resource_names_it_or_says_why_not(
        self,
    ) -> None:
        assert not set(RESOURCE_NAMES) & set(NAMES_NEVER_KEPT)
        for spec in SPECS:
            ids = [p for p, leaf in leaf_paths(spec.tree) if leaf.kind is LeafKind.ARN]
            if spec.operation.startswith(("List", "Describe")) and ids:
                assert spec.key in RESOURCE_NAMES or spec.key in NAMES_NEVER_KEPT, spec.key
        assert all(reason for reason in NAMES_NEVER_KEPT.values())

    # What each operation of RESOURCE_NAMES collects, as the capability catalog names it
    OWN_KIND: Mapping[tuple[str, str], str] = {
        ("bedrock-agentcore-control", "ListCodeInterpreters"): "code_interpreter",
        ("bedrock-agentcore-control", "GetCodeInterpreter"): "code_interpreter",
        ("bedrock-agentcore-control", "ListBrowsers"): "browser",
        ("bedrock-agentcore-control", "GetBrowser"): "browser",
        ("bedrock-agentcore-control", "ListMemories"): "memory",
        ("bedrock-agentcore-control", "GetMemory"): "memory",
        ("bedrock-agentcore-control", "ListPolicyEngines"): "policy_engine",
        ("bedrock-agentcore-control", "GetPolicyEngine"): "policy_engine",
        ("bedrock-agentcore-control", "ListPolicies"): "policy",
        ("bedrock-agentcore-control", "ListWorkloadIdentities"): "workload_identity",
        ("bedrock-agentcore-control", "ListOauth2CredentialProviders"): (
            "oauth2_credential_provider"
        ),
        ("bedrock-agentcore-control", "ListApiKeyCredentialProviders"): (
            "api_key_credential_provider"
        ),
        ("secretsmanager", "ListSecrets"): "aws_secretsmanager_secret",
        ("ecr", "DescribeRepositories"): "aws_ecr_repository",
        ("s3", "ListBuckets"): "aws_s3_bucket",
        ("dynamodb", "ListTables"): "aws_dynamodb_table",
        ("lambda", "GetFunctionConfiguration"): "aws_lambda_function",
    }

    def test_only_kinds_an_agent_can_own_make_an_environment_value_kept(self) -> None:
        """Review U-4: the kinds of the catalog's targets, without the kinds that are never
        another agent's own and without IAM roles."""
        from threatcode.agentcore import capabilities
        from threatcode.agentcore.access import NOT_OWNED_KINDS

        ownable = (
            {
                target.kind.value if target.kind is not None else target.terraform_type
                for capability in capabilities.CAPABILITIES
                for target in capability.targets
            }
            - set(NOT_OWNED_KINDS)
            - {"aws_iam_role", ""}
        )
        assert set(RESOURCE_NAMES) == set(self.OWN_KIND)
        assert set(self.OWN_KIND.values()) <= ownable
        # Every ownable kind the collector reads makes a value kept
        assert ownable - set(self.OWN_KIND.values()) == set()

    def test_a_resource_name_that_is_no_kept_name_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        key = ("bedrock-agentcore-control", "GetAgentRuntime")
        for bad in ("status", "environmentVariables", "nothing"):
            monkeypatch.setattr(
                allowlist, "RESOURCE_NAMES", {**RESOURCE_NAMES, key: frozenset({bad})}
            )
            with pytest.raises(AllowlistError):
                allowlist._check_resource_names()

    def test_throttling_and_denied_codes_do_not_overlap(self) -> None:
        assert not THROTTLING_CODES & DENIED_CODES

    def test_the_users_and_groups_filter_is_fixed(self) -> None:
        spec = spec_for("iam", "GetAccountAuthorizationDetails")
        assert spec.parameters["Filter"] == Fixed(("Role", "LocalManagedPolicy"))

    def test_an_operation_off_the_list_is_refused(self) -> None:
        with pytest.raises(AllowlistError, match="not on the collector's allowlist"):
            spec_for("secretsmanager", "GetSecretValue")
        with pytest.raises(AllowlistError):
            spec_for("bedrock-agentcore", "GetAgentRuntime")  # the data-plane service


class TestParameters:
    def test_fixed_values_are_required_and_exact(self) -> None:
        spec = spec_for("iam", "GetAccountAuthorizationDetails")
        spec.check_parameters({"Filter": ["Role", "LocalManagedPolicy"]})
        spec.check_parameters(
            {"Filter": ("Role", "LocalManagedPolicy"), "Marker": "m", "MaxItems": 100}
        )
        with pytest.raises(AllowlistError, match="'Filter' is required"):
            spec.check_parameters({})
        for wrong in (["Role", "LocalManagedPolicy", "User"], ["User"], "Role"):
            with pytest.raises(AllowlistError, match="value of 'Filter'"):
                spec.check_parameters({"Filter": wrong})

    def test_a_parameter_off_the_spec_is_refused(self) -> None:
        spec = spec_for("bedrock-agentcore-control", "ListBrowsers")
        spec.check_parameters({"type": "CUSTOM"})
        with pytest.raises(AllowlistError, match="'type' is required"):
            spec.check_parameters({})
        with pytest.raises(AllowlistError, match="value of 'type'"):
            spec.check_parameters({"type": "SYSTEM"})
        with pytest.raises(AllowlistError, match="'extra' is not allowed"):
            spec.check_parameters({"type": "CUSTOM", "extra": 1})

    def test_get_policy_reads_aws_managed_policies_only(self) -> None:
        spec = spec_for("iam", "GetPolicy")
        spec.check_parameters({"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})
        spec.check_parameters({"PolicyArn": "arn:aws-cn:iam::aws:policy/service-role/X"})
        for wrong in (
            "arn:aws:iam::123456789012:policy/Mine",
            "arn:aws:iam::aws:policy/X and more",
            "arn:aws:iam::aws:policy/",
        ):
            with pytest.raises(AllowlistError):
                spec.check_parameters({"PolicyArn": wrong})

    def test_resource_parameters_must_be_of_their_service(self) -> None:
        cases = [
            (
                ("lambda", "GetFunctionConfiguration"),
                "FunctionName",
                "arn:aws:lambda:us-east-1:123456789012:function:fn:$LATEST",
                "arn:aws:lambda:us-east-1:123456789012:layer:fn",
            ),
            (
                ("dynamodb", "GetResourcePolicy"),
                "ResourceArn",
                "arn:aws:dynamodb:us-east-1:123456789012:table/orders",
                "arn:aws:dynamodb:us-east-1:123456789012:table/orders/stream/x",
            ),
            (
                ("secretsmanager", "GetResourcePolicy"),
                "SecretId",
                "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-AbCdEf",
                "db-AbCdEf",
            ),
            (
                ("bedrock-agentcore-control", "GetResourcePolicy"),
                "resourceArn",
                "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/rt_1-abc/runtime-endpoint/DEFAULT",
                "arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/m-1",
            ),
            (("s3", "GetBucketPolicy"), "Bucket", "my.bucket-1", "My_Bucket"),
            (("ecr", "GetRepositoryPolicy"), "repositoryName", "team/app", "team//app"),
        ]
        for key, name, good, bad in cases:
            spec = spec_for(*key)
            spec.check_parameters({name: good})
            with pytest.raises(AllowlistError):
                spec.check_parameters({name: bad})

    def test_paging_parameters_are_bounded(self) -> None:
        spec = spec_for("bedrock-agentcore-control", "ListAgentRuntimes")
        spec.check_parameters({})
        spec.check_parameters({"nextToken": "t", "maxResults": 100})
        for wrong in (
            {"maxResults": 101},
            {"maxResults": 0},
            {"maxResults": True},
            {"nextToken": ""},
        ):
            with pytest.raises(AllowlistError):
                spec.check_parameters(wrong)
        assert spec.page_parameters == {"nextToken", "maxResults"}

    def test_no_message_holds_a_value(self) -> None:
        spec = spec_for("bedrock-agentcore-control", "GetAgentRuntime")
        for parameters in (
            {"agentRuntimeId": CANARY + " x", "agentRuntimeVersion": "1"},
            {"agentRuntimeId": "a", "agentRuntimeVersion": CANARY},
            {"agentRuntimeId": "a", "agentRuntimeVersion": "1", "extra": CANARY},
        ):
            with pytest.raises(AllowlistError) as caught:
                spec.check_parameters(parameters)
            assert CANARY not in str(caught.value)


class TestKeepTree:
    def test_overlapping_entries_are_refused(self) -> None:
        with pytest.raises(AllowlistError):
            compile_keep([Keep("a.b", LeafKind.ID), Keep("a", LeafKind.ID)])
        with pytest.raises(AllowlistError):
            compile_keep([Keep("a", LeafKind.ID), Keep("a.b", LeafKind.ID)])
        with pytest.raises(AllowlistError):
            compile_keep([Keep("a[].b", LeafKind.ID), Keep("a.c", LeafKind.ID)])
        with pytest.raises(AllowlistError):
            compile_keep([Keep("a", LeafKind.ID), Keep("a", LeafKind.ARN)])
        with pytest.raises(AllowlistError):
            compile_keep([Keep("a.b-c", LeafKind.ID)])

    def test_a_name_in_arn_needs_an_arn_beside_it(self) -> None:
        with pytest.raises(AllowlistError):
            Keep("name", LeafKind.NAME_IN_ARN)
        with pytest.raises(AllowlistError):
            Keep("name", LeafKind.ID, arn_sibling="arn")
        with pytest.raises(AllowlistError):
            compile_keep([Keep("name", LeafKind.NAME_IN_ARN, "arn")])
        with pytest.raises(AllowlistError):
            compile_keep([Keep("name", LeafKind.NAME_IN_ARN, "arn"), Keep("arn", LeafKind.ID)])
        compile_keep([Keep("name", LeafKind.NAME_IN_ARN, "arn"), Keep("arn", LeafKind.ARN)])

    def test_a_paged_spec_has_one_page_token(self) -> None:
        with pytest.raises(AllowlistError):
            allowlist.OperationSpec(
                "s", "Op", ("s:Op",), {}, (), "a reason long enough", paginated=True
            )
        with pytest.raises(AllowlistError):
            allowlist.OperationSpec("s", "Op", ("s:Op",), {"t": PageToken()}, (), "a reason here")


# ---------------------------------------------------------------------------
# Drift against botocore's model
# ---------------------------------------------------------------------------

STRING_KINDS = {
    LeafKind.ARN,
    LeafKind.ID,
    LeafKind.ENUM,
    LeafKind.NAME_IN_ARN,
    LeafKind.CEDAR,
    LeafKind.ECR_IMAGE,
    LeafKind.POLICY_DOCUMENT,
}


def walk(shape: Any, path: str) -> list[tuple[str, Any]]:
    """The member shapes along a keep path, each with its name."""
    found: list[tuple[str, Any]] = []
    for raw in path.split("."):
        name, listed = (raw[:-2], True) if raw.endswith("[]") else (raw, False)
        assert shape.type_name == "structure", f"{path}: {name} is under a {shape.type_name}"
        assert name in shape.members, f"{path}: the model has no member {name}"
        shape = shape.members[name]
        found.append((name, shape))
        if listed:
            assert shape.type_name == "list", f"{path}: {name} is not a list"
            shape = shape.member
            found.append((f"{name}[]", shape))
    return found


@pytest.fixture(scope="module")
def botocore_present() -> None:
    require_botocore()


@pytest.mark.usefixtures("botocore_present")
class TestDrift:
    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_the_operation_and_its_parameters_exist(self, spec: allowlist.OperationSpec) -> None:
        model = service_model(spec.service)
        assert spec.operation in model.operation_names
        operation = model.operation_model(spec.operation)
        inputs = operation.input_shape.members if operation.input_shape else {}
        for name, rule in spec.parameters.items():
            assert name in inputs, f"{name} is not a parameter of {spec.operation}"
            shape = inputs[name]
            if isinstance(rule, Fixed) and isinstance(rule.value, tuple):
                assert shape.type_name == "list"
                enum = shape.member.enum
                assert not enum or set(rule.value) <= set(enum)
            elif isinstance(rule, Fixed):
                assert (
                    shape.type_name
                    == {str: "string", int: "integer", bool: "boolean"}[type(rule.value)]
                )
                assert not shape.enum or rule.value in shape.enum
            elif isinstance(rule, (Matching, PageToken)):
                assert shape.type_name == "string"
            else:
                assert isinstance(rule, PageSize)
                assert shape.type_name == "integer"

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_paging_follows_the_paginator(self, spec: allowlist.OperationSpec) -> None:
        paginator = paginators(spec.service).get(spec.operation)
        assert spec.paginated == (paginator is not None)
        if paginator is None:
            return
        tokens = {n for n, r in spec.parameters.items() if isinstance(r, PageToken)}
        sizes = {n for n, r in spec.parameters.items() if isinstance(r, PageSize)}
        assert tokens == {paginator["input_token"]}
        assert sizes == {paginator["limit_key"]}
        output = paginator["output_token"]
        for entry in spec.keep:
            assert segments(entry.path)[0] != output

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_every_keep_path_exists_with_its_kind(self, spec: allowlist.OperationSpec) -> None:
        output = service_model(spec.service).operation_model(spec.operation).output_shape
        for entry in spec.keep:
            leaf = walk(output, entry.path)[-1][1]
            kind = entry.kind
            if kind in STRING_KINDS:
                assert leaf.type_name == "string", entry.path
                assert bool(leaf.enum) == (kind is LeafKind.ENUM), entry.path
            elif kind is LeafKind.BOOL:
                assert leaf.type_name == "boolean", entry.path
            elif kind is LeafKind.INT:
                assert leaf.type_name in ("integer", "long"), entry.path
            elif kind is LeafKind.ENVIRONMENT:
                assert leaf.type_name == "map", entry.path
                assert leaf.key.type_name == "string", entry.path
                assert leaf.value.type_name == "string", entry.path
            else:
                assert kind is LeafKind.PRESENCE
                assert leaf.type_name in ("structure", "list"), entry.path
            if kind is LeafKind.POLICY_DOCUMENT and spec.service == "iam":
                assert leaf.name == "policyDocumentType"

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_every_sensitive_member_is_dropped_or_listed(
        self, spec: allowlist.OperationSpec
    ) -> None:
        output = service_model(spec.service).operation_model(spec.operation).output_shape
        for entry in spec.keep:
            along = walk(output, entry.path)
            # Presence of a sensitive block reveals nothing of its content
            checked = along[:-1] if entry.kind is LeafKind.PRESENCE else along
            if any(is_sensitive(shape) for _, shape in checked):
                assert (spec.service, spec.operation, entry.path) in KEPT_SENSITIVE, entry.path

    def test_every_kept_sensitive_path_is_one_the_model_marks(self) -> None:
        for service, operation, path in KEPT_SENSITIVE:
            output = service_model(service).operation_model(operation).output_shape
            assert any(is_sensitive(shape) for _, shape in walk(output, path)), path

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_absent_codes_are_modeled_or_explained(self, spec: allowlist.OperationSpec) -> None:
        operation = service_model(spec.service).operation_model(spec.operation)
        # The code AWS sends, which botocore's ClientError carries: the error shape's
        # ``code`` where the model gives one (IAM's NoSuchEntityException sends
        # NoSuchEntity), else its name
        modeled = {error.error_code for error in operation.error_shapes}
        for code in spec.absent_codes:
            assert code in modeled or (spec.service, spec.operation, code) in (
                ABSENT_CODES_NOT_MODELED
            ), code
        if not any(isinstance(rule, Matching) for rule in spec.parameters.values()):
            assert not spec.absent_codes, "a call that names nothing cannot miss it"

    def test_the_absent_codes_the_operations_do_not_model_are_codes_of_the_service(
        self,
    ) -> None:
        """S3's operations list no errors; its model lists the codes it sends in the
        documentation of ``Error.Code``, and names ``NoSuchBucket`` as an error shape."""
        assert {service for service, _, _ in ABSENT_CODES_NOT_MODELED} == {"s3"}
        s3 = service_model("s3")
        listed = s3.shape_for("Error").members["Code"].documentation
        for _, operation, code in ABSENT_CODES_NOT_MODELED:
            assert not s3.operation_model(operation).error_shapes
            assert f"<i>Code:</i> {code}</p>" in listed, code
        assert s3.shape_for("NoSuchBucket").error_code == "NoSuchBucket"

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_modeled_throttling_and_denial_codes_are_known(
        self, spec: allowlist.OperationSpec
    ) -> None:
        operation = service_model(spec.service).operation_model(spec.operation)
        for error in operation.error_shapes:
            name = error.error_code
            if "Throttl" in name or "TooManyRequests" in name:
                assert name in THROTTLING_CODES
            if "AccessDenied" in name or "Unauthorized" in name:
                assert name in DENIED_CODES
            assert not (name in spec.absent_codes and name in THROTTLING_CODES | DENIED_CODES)

    def test_no_agentcore_spec_is_a_data_plane_operation(self) -> None:
        assert all(service != "bedrock-agentcore" for service, _ in ALLOWLIST)
        data_plane = service_model("bedrock-agentcore")
        control = service_model("bedrock-agentcore-control")
        for service, operation in ALLOWLIST:
            if service == "bedrock-agentcore-control":
                assert operation in control.operation_names
                if operation in data_plane.operation_names:
                    # Same name in both planes: the spec's IAM action is still a read
                    action = snapshots.iam_action(f"bedrock-agentcore:{operation}")
                    assert action is not None
                    assert "IsDataPlane" not in action.annotations


class TestScope:
    """One account and one Region per run (review U-1)."""

    SCOPE = Scope(partition="aws", region="us-east-1", account="123456789012")

    def test_every_parameter_that_can_hold_an_arn_is_an_arn_rule(self) -> None:
        arnlike = (
            "arn:aws:lambda:us-east-1:123456789012:function:f",
            "arn:aws:iam::aws:policy/ReadOnlyAccess",
            "arn:",
        )
        for spec in SPECS:
            for name, rule in spec.parameters.items():
                if isinstance(rule, Arn):
                    assert rule.pattern.startswith("arn:"), (spec.key, name)
                elif isinstance(rule, Matching):
                    assert not rule.pattern.startswith("arn"), (spec.key, name)
                    for text in arnlike:
                        assert re.fullmatch(rule.pattern, text) is None, (spec.key, name)

    @pytest.mark.parametrize(
        ("service", "operation", "parameters", "refused"),
        [
            (
                "lambda",
                "GetFunctionConfiguration",
                {"FunctionName": "arn:aws:lambda:us-east-1:123456789012:function:f"},
                None,
            ),
            (
                "lambda",
                "GetFunctionConfiguration",
                {"FunctionName": "arn:aws:lambda:us-east-1:999988887777:function:f"},
                "another_account",
            ),
            (
                "lambda",
                "GetFunctionConfiguration",
                {"FunctionName": "arn:aws:lambda:us-west-2:123456789012:function:f"},
                "another_region",
            ),
            (
                "lambda",
                "GetFunctionConfiguration",
                {"FunctionName": "arn:aws-cn:lambda:us-east-1:123456789012:function:f"},
                "another_partition",
            ),
            ("iam", "GetPolicy", {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, None),
            (
                "iam",
                "GetPolicy",
                {"PolicyArn": "arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess"},
                "another_partition",
            ),
            (
                "dynamodb",
                "GetResourcePolicy",
                {"ResourceArn": "arn:aws:dynamodb:us-east-1:123456789012:table/t1x"},
                None,
            ),
            (
                "dynamodb",
                "GetResourcePolicy",
                {"ResourceArn": "arn:aws:dynamodb:eu-west-1:123456789012:table/t1x"},
                "another_region",
            ),
            ("s3", "GetBucketPolicy", {"Bucket": "any-bucket"}, None),
        ],
    )
    def test_the_scope_refuses_an_arn_of_another_partition_account_or_region(
        self, service: str, operation: str, parameters: dict[str, str], refused: str | None
    ) -> None:
        spec = spec_for(service, operation)
        spec.check_parameters(parameters)
        assert self.SCOPE.refusal(spec, parameters) == refused

    def test_an_aws_managed_policy_names_the_account_aws_only(self) -> None:
        rule = spec_for("iam", "GetPolicy").parameters["PolicyArn"]
        assert isinstance(rule, Arn) and rule.owner == "aws"
        assert self.SCOPE.arn_refusal(rule, "arn:aws:iam::123456789012:policy/p") == (
            "another_account"
        )


FUNCTION = "arn:aws:lambda:us-east-1:123456789012:function:order-lookup"


@pytest.mark.parametrize(
    "value",
    [
        FUNCTION,
        f"{FUNCTION}:$LATEST",
        f"{FUNCTION}:7",
        f"{FUNCTION}:live_alias",
        "arn:aws-us-gov:lambda:us-gov-west-1:123456789012:function:f",
    ],
)
def test_the_lambda_pattern_takes_a_function_arn_of_one_account(value: str) -> None:
    """Review V1 (W-7): the pattern of ``GetFunctionConfiguration`` is tested on its own.

    It is the first of two layers: the pattern says the value is the ARN of one function
    of one account, and the scope check (``Scope.refusal``) that this account, Region and
    partition are the run's. Both stay, since each refuses what the other lets through: a
    function name alone or a partial ARN fits no scope rule, and an ARN of another account
    fits the pattern."""
    spec = spec_for("lambda", "GetFunctionConfiguration")
    assert re.fullmatch(LAMBDA_FUNCTION_ARN, value)
    spec.check_parameters({"FunctionName": value})


@pytest.mark.parametrize(
    "value",
    [
        "arn:aws:lambda:us-east-1::function:f",
        "arn:aws:lambda:us-east-1:12345678901:function:f",
        "arn:aws:lambda:us-east-1:1234567890123:function:f",
        "arn:aws:lambda:us-east-1:*:function:f",
        "arn:aws:lambda:us-east-1:aws:function:f",
        "arn:aws:lambda::123456789012:function:f",
        "arn:aws:lambda:us-east-1:123456789012:function:*",
        "arn:aws:lambda:us-east-1:123456789012:function:",
        "arn:aws:lambda:us-east-1:123456789012:function",
        "arn:aws:lambda:us-east-1:123456789012:layer:f",
        "arn:aws:lambda:us-east-1:123456789012:function:f:1:2",
        "arn:aws:lambda:us-east-1:123456789012:function:f\n",
        "arn:aws:s3:us-east-1:123456789012:function:f",
        "order-lookup",
        "123456789012:function:order-lookup",
    ],
)
def test_the_lambda_pattern_refuses_any_other_value(value: str) -> None:
    spec = spec_for("lambda", "GetFunctionConfiguration")
    assert re.fullmatch(LAMBDA_FUNCTION_ARN, value) is None
    with pytest.raises(AllowlistError):
        spec.check_parameters({"FunctionName": value})

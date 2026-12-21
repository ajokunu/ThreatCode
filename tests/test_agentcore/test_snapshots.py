"""The vendored AWS data and the loader that answers questions about it."""

from __future__ import annotations

import ast
import hashlib
import json
from collections.abc import Callable, Iterator
from importlib.resources import files
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from threatcode.agentcore import _data, facts, snapshots
from threatcode.agentcore.snapshots import ActionScoping, EnumMatch, ManagedPolicyStatus

if TYPE_CHECKING:
    from importlib.abc import Traversable

AC = "AWS::BedrockAgentCore::"
RUNTIME, GATEWAY, TARGET = AC + "Runtime", AC + "Gateway", AC + "GatewayTarget"
MEMORY, INTERPRETER, BROWSER = AC + "Memory", AC + "CodeInterpreterCustom", AC + "BrowserCustom"

OTHER_TYPES = {
    "AWS::IAM::Role",
    "AWS::IAM::Policy",
    "AWS::IAM::ManagedPolicy",
    "AWS::IAM::RolePolicy",
    "AWS::Lambda::Function",
    "AWS::S3::Bucket",
    "AWS::ECR::Repository",
    "AWS::SecretsManager::Secret",
    "AWS::DynamoDB::Table",
    "AWS::KMS::Key",
}
SERVICES = {
    "bedrock-agentcore",
    "bedrock",
    "ecr",
    "s3",
    "secretsmanager",
    "lambda",
    "sts",
    "iam",
    "dynamodb",
    "kms",
}
FULL_POLICIES = {
    "AdministratorAccess",
    "PowerUserAccess",
    "ReadOnlyAccess",
    "BedrockAgentCoreFullAccess",
    "AmazonBedrockFullAccess",
    "AmazonS3FullAccess",
    "SecretsManagerReadWrite",
    "AmazonEC2ContainerRegistryFullAccess",
    "AmazonEC2ContainerRegistryReadOnly",
    "AmazonEC2ContainerRegistryPullOnly",
    "AWSLambda_FullAccess",
    "AmazonDynamoDBFullAccess",
    "IAMFullAccess",
    "CloudWatchLogsFullAccess",
}
ALLOWED_HOSTS = {
    "schema.cloudformation.us-east-1.amazonaws.com",
    "servicereference.us-east-1.amazonaws.com",
    "docs.aws.amazon.com",
    "raw.githubusercontent.com",
}


def _walk(directory: Traversable, prefix: str = "") -> list[str]:
    found: list[str] = []
    for child in directory.iterdir():
        if child.is_dir():
            found.extend(_walk(child, f"{prefix}{child.name}/"))
        else:
            found.append(f"{prefix}{child.name}")
    return found


class TestManifest:
    def test_matches_the_stored_files_byte_for_byte(self) -> None:
        root = files("threatcode.agentcore").joinpath("data", "snapshots")
        manifest = json.loads(root.joinpath("manifest.json").read_bytes())
        assert len(manifest["files"]) >= 80
        for entry in manifest["files"]:
            raw = root.joinpath(*entry["path"].split("/")).read_bytes()
            assert hashlib.sha256(raw).hexdigest() == entry["sha256"], entry["path"]
            assert len(raw) == entry["bytes"], entry["path"]
        assert manifest["total_bytes"] == sum(entry["bytes"] for entry in manifest["files"])

    def test_lists_every_stored_file_and_nothing_else(self) -> None:
        root = files("threatcode.agentcore").joinpath("data", "snapshots")
        stored = sorted(path for path in _walk(root) if path != "manifest.json")
        assert stored == sorted(entry.path for entry in snapshots.manifest().files)

    def test_says_where_and_when_each_file_came_from(self) -> None:
        manifest = snapshots.manifest()
        transforms = dict(manifest.transforms)
        assert manifest.retrieved == snapshots.snapshot_date()
        for entry in manifest.files:
            host = entry.source_url.split("/")[2]
            assert entry.source_url.startswith("https://") and host in ALLOWED_HOSTS, entry.path
            assert len(entry.retrieved) == 10 and entry.retrieved[4] == "-", entry.path
            assert len(entry.describes) > 20, entry.path
            assert transforms.get(entry.transform), entry.path
            assert len(entry.sha256) == 64

    def test_the_loader_agrees(self) -> None:
        assert snapshots.verify_snapshot() == []

    def test_a_changed_byte_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        real = _data.read_bytes

        def flipped(relative: str) -> bytes:
            raw = real(relative)
            return raw[:-2] + b" \n" if relative.endswith("iam/sts.json") else raw

        monkeypatch.setattr(snapshots, "read_bytes", flipped)
        with pytest.raises(snapshots.SnapshotError, match="iam/sts.json does not match"):
            snapshots.read_snapshot_file("iam/sts.json")
        assert any("iam/sts.json" in problem for problem in snapshots.verify_snapshot())

    def test_a_missing_file_is_a_clear_error(self) -> None:
        with pytest.raises(_data.AgentCoreDataError, match="snapshots/iam/nope.json is missing"):
            _data.read_bytes("snapshots/iam/nope.json")
        with pytest.raises(snapshots.SnapshotError, match="not listed"):
            snapshots.read_snapshot_file("iam/nope.json")
        with pytest.raises(_data.AgentCoreDataError, match="not a path inside"):
            _data.read_bytes("../facts.json")

    def test_every_file_is_small_canonical_json(self) -> None:
        for entry in snapshots.manifest().files:
            raw = snapshots.read_snapshot_file(entry.path)
            data = json.loads(raw)
            canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            assert raw == canonical.encode() + b"\n", entry.path
        assert snapshots.manifest().total_bytes < 1_500_000


class TestManifestValidation:
    @pytest.fixture
    def install(self, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[object], None]]:
        real = _data.read_bytes

        def install(manifest: object) -> None:
            def read(relative: str) -> bytes:
                if relative == snapshots.MANIFEST_PATH:
                    return json.dumps(manifest).encode()
                return real(relative)

            monkeypatch.setattr(snapshots, "read_bytes", read)
            snapshots.manifest.cache_clear()

        yield install
        monkeypatch.undo()
        snapshots.manifest.cache_clear()

    @pytest.mark.parametrize(
        ("change", "message"),
        [
            ({"format": 2}, "format 2, expected 1"),
            ({"files": {}}, "needs a files list"),
            ({"transforms": []}, "needs a files list"),
            ({"files": ["iam/sts.json"]}, "not an object"),
            ({"files": [{"path": "iam/sts.json"}]}, "no byte count"),
            ({"files": [{"path": "", "bytes": 1}]}, "has no path"),
            ({"files": [{"path": "iam/sts.json", "bytes": True}]}, "no byte count"),
            ({"retrieved": None}, "has no retrieved"),
        ],
    )
    def test_a_malformed_manifest_is_refused(
        self, install: Callable[[object], None], change: dict[str, object], message: str
    ) -> None:
        manifest = json.loads(_data.read_bytes(snapshots.MANIFEST_PATH))
        manifest.update(change)
        install(manifest)
        with pytest.raises(snapshots.SnapshotError, match=message):
            snapshots.manifest()

    def test_a_path_listed_twice_or_a_bad_field_is_refused(
        self, install: Callable[[object], None]
    ) -> None:
        manifest = json.loads(_data.read_bytes(snapshots.MANIFEST_PATH))
        manifest["files"].append(dict(manifest["files"][0]))
        install(manifest)
        with pytest.raises(snapshots.SnapshotError, match="listed twice"):
            snapshots.manifest()
        manifest["files"].pop()
        manifest["files"][0]["source_member"] = 7
        install(manifest)
        with pytest.raises(snapshots.SnapshotError, match="source_member must be text"):
            snapshots.manifest()

    def test_the_real_manifest_is_back_afterwards(self) -> None:
        assert len(snapshots.manifest().files) >= 80


class TestCloudFormation:
    def test_how_a_documented_ref_example_is_compared_with_the_schema(self) -> None:
        fits = snapshots._example_fits
        role_arn = "arn:aws:iam::123456789012:role/agent"
        assert fits(RUNTIME, ("RoleArn",), role_arn) is True  # matches the pattern
        assert (
            fits(MEMORY, ("MemoryArn",), "arn:aws:bedrock-agentcore:eu-west-1:1:memory/x") is True
        )
        assert fits(MEMORY, ("MemoryArn",), "my-memory-a1b2c3d4e5") is False
        assert fits(RUNTIME, ("AgentRuntimeId",), role_arn) is False
        assert fits(TARGET, ("GatewayIdentifier", "TargetId"), "one-part-only") is False
        assert fits(GATEWAY, ("GatewayIdentifier",), "Not A Gateway Id") is None
        assert fits(GATEWAY, ("NoSuchProperty",), "x") is None
        assert fits(RUNTIME, ("Description",), "x") in (True, None)

    def test_every_required_type_is_vendored(self) -> None:
        types = set(snapshots.cloudformation_types())
        assert OTHER_TYPES <= types
        agentcore = {name for name in types if name.startswith(AC)}
        assert len(agentcore) >= 27
        assert {RUNTIME, GATEWAY, TARGET, MEMORY, INTERPRETER, BROWSER, AC + "Harness"} <= agentcore
        assert len(types) == len(OTHER_TYPES) + len(agentcore)

    def test_property_paths(self) -> None:
        assert snapshots.has_property(RUNTIME, "NetworkConfiguration.NetworkMode")
        assert snapshots.has_property(RUNTIME, ("NetworkConfiguration", "NetworkMode"))
        assert snapshots.has_property(RUNTIME, "EnvironmentVariables.*")
        assert snapshots.has_property(TARGET, "TargetConfiguration.Mcp.McpServer.Endpoint")
        assert snapshots.has_property(
            TARGET, "CredentialProviderConfigurations.*.CredentialProviderType"
        )
        assert snapshots.has_property("AWS::IAM::Role", "Policies.*.PolicyDocument")
        assert not snapshots.has_property(RUNTIME, "NetworkConfiguration.Mode")
        assert not snapshots.has_property(RUNTIME, "networkConfiguration.NetworkMode")
        # a list needs the * segment, so a table cannot skip over it by accident
        assert not snapshots.has_property(
            TARGET, "CredentialProviderConfigurations.CredentialProviderType"
        )
        assert snapshots.property_info(RUNTIME, "Nope") is None

    def test_enum_values(self) -> None:
        assert snapshots.enum_values(GATEWAY, "AuthorizerType") == (
            "CUSTOM_JWT",
            "AWS_IAM",
            "NONE",
            "AUTHENTICATE_ONLY",
        )
        assert snapshots.enum_values(INTERPRETER, "NetworkConfiguration.NetworkMode") == (
            "PUBLIC",
            "SANDBOX",
            "VPC",
        )
        assert snapshots.enum_values(BROWSER, "NetworkConfiguration.NetworkMode") == (
            "PUBLIC",
            "VPC",
        )
        assert snapshots.enum_values(GATEWAY, "Name") is None
        assert snapshots.enum_values(GATEWAY, "NoSuchProperty") is None
        info = snapshots.property_info(AC + "Policy", "EnforcementMode")
        assert info is not None and info.default == "ACTIVE" and info.types == ("string",)

    def test_an_unknown_enum_value_is_unknown_not_an_error_and_not_a_match(self) -> None:
        classify = snapshots.classify_enum_value
        assert classify(GATEWAY, "AuthorizerType", "NONE") is EnumMatch.KNOWN
        assert classify(GATEWAY, "AuthorizerType", "MUTUAL_TLS") is EnumMatch.UNKNOWN
        assert classify(GATEWAY, "AuthorizerType", "none") is EnumMatch.UNKNOWN
        assert classify(GATEWAY, "AuthorizerType", None) is EnumMatch.UNKNOWN
        assert classify(GATEWAY, "AuthorizerType", {"Ref": "Param"}) is EnumMatch.UNKNOWN
        assert classify(GATEWAY, "AuthorizerType", ["NONE"]) is EnumMatch.UNKNOWN
        assert classify(GATEWAY, "Name", "anything") is EnumMatch.UNCONSTRAINED
        # a property or a type newer than the snapshot is unknown too, never an exception
        assert classify(GATEWAY, "PropertyAddedNextYear", "X") is EnumMatch.UNKNOWN
        assert classify(AC + "TypeAddedNextYear", "Mode", "X") is EnumMatch.UNKNOWN
        assert classify("not a type", "", "X") is EnumMatch.UNKNOWN
        assert EnumMatch.UNKNOWN is not EnumMatch.KNOWN

    @pytest.mark.parametrize("path", [None, 7, "", ".", "a..b", (), ("a", ""), ("a", 7), b"Name"])
    def test_what_is_not_a_property_path(self, path: object) -> None:
        # classify_enum_value promises never to raise: a path of None is unknown, like any other
        assert snapshots.classify_enum_value(GATEWAY, path, "X") is EnumMatch.UNKNOWN  # type: ignore[arg-type]
        assert snapshots.classify_enum_value(None, path, "X") is EnumMatch.UNKNOWN  # type: ignore[arg-type]
        # the lookups raise the loader's own error, which is still a ValueError
        for lookup in (snapshots.property_info, snapshots.has_property, snapshots.enum_values):
            with pytest.raises(snapshots.PropertyPathError, match="not a property path") as caught:
                lookup(GATEWAY, path)  # type: ignore[arg-type]
            assert isinstance(caught.value, snapshots.SnapshotError)
            assert isinstance(caught.value, _data.AgentCoreDataError)
            assert isinstance(caught.value, ValueError)

    def test_required_properties(self) -> None:
        assert set(snapshots.required_properties(RUNTIME)) == {
            "AgentRuntimeName",
            "AgentRuntimeArtifact",
            "RoleArn",
        }
        # the role is optional on a code interpreter and on a browser
        for type_name in (INTERPRETER, BROWSER):
            assert set(snapshots.required_properties(type_name)) == {"Name", "NetworkConfiguration"}
            assert snapshots.has_property(type_name, "ExecutionRoleArn")
        assert "ExecutionRoleArn" in snapshots.required_properties(AC + "Harness")
        with pytest.raises(snapshots.UnknownResourceTypeError):
            snapshots.required_properties("AWS::EC2::Instance")

    def test_a_type_that_is_not_vendored_is_a_clear_error(self) -> None:
        with pytest.raises(
            snapshots.UnknownResourceTypeError, match="AWS::EC2::Instance is not vendored"
        ):
            snapshots.has_property("AWS::EC2::Instance", "ImageId")
        with pytest.raises(
            snapshots.UnknownResourceTypeError, match="not a CloudFormation resource type"
        ):
            snapshots.return_values("aws_instance")
        with pytest.raises(ValueError, match="not a property path"):
            snapshots.has_property(RUNTIME, "")
        with pytest.raises(snapshots.UnknownResourceTypeError):
            snapshots.has_property(None, "Name")  # type: ignore[arg-type]

    def test_ref_returns_the_primary_identifier(self) -> None:
        assert snapshots.ref_returns(GATEWAY) == ("GatewayIdentifier",)
        assert snapshots.ref_returns(TARGET) == ("GatewayIdentifier", "TargetId")
        assert snapshots.ref_returns(MEMORY) == ("MemoryArn",)
        assert snapshots.ref_returns(RUNTIME) == ("AgentRuntimeId",)
        assert snapshots.ref_returns("AWS::IAM::Role") == ("RoleName",)
        assert snapshots.ref_returns("AWS::IAM::RolePolicy") == ("PolicyName", "RoleName")
        assert snapshots.REF_SEPARATOR == "|"

    def test_ref_reports_where_schema_and_documentation_disagree(self) -> None:
        agree = {
            name: snapshots.return_values(name).ref_sources_agree
            for name in snapshots.cloudformation_types()
        }
        disagree = {name for name, value in agree.items() if value is False}
        assert disagree == {RUNTIME, INTERPRETER, BROWSER, AC + "BrowserProfile"}
        assert agree[GATEWAY] is True and agree[TARGET] is True and agree[MEMORY] is True
        assert agree[AC + "Harness"] is None
        runtime = snapshots.return_values(RUNTIME)
        assert runtime.ref_documented_example is not None
        assert runtime.ref_documented_example.startswith("arn:aws:bedrock-agentcore:")

    def test_getatt_attributes(self) -> None:
        assert {"MemoryArn", "MemoryId"} <= set(snapshots.getatt_attributes(MEMORY))
        assert {"AgentRuntimeArn", "AgentRuntimeId"} <= set(snapshots.getatt_attributes(RUNTIME))
        assert {"GatewayArn", "GatewayIdentifier", "GatewayUrl"} <= set(
            snapshots.getatt_attributes(GATEWAY)
        )
        assert {"Arn", "RoleId"} == set(snapshots.getatt_attributes("AWS::IAM::Role"))
        assert (
            "MemoryStrategies.*.SemanticMemoryStrategy.StrategyId"
            in snapshots.getatt_attributes(MEMORY)
        )
        for name in snapshots.cloudformation_types():
            values = snapshots.return_values(name)
            undocumented = set(values.getatt_documented) - set(values.getatt)
            assert not undocumented, (
                f"{name}: documented but not read-only in the schema: {undocumented}"
            )


class TestIam:
    def test_every_required_service_is_vendored(self) -> None:
        assert set(snapshots.iam_services()) == SERVICES

    def test_known_and_unknown_actions(self) -> None:
        assert snapshots.is_known_action("bedrock-agentcore:InvokeAgentRuntime")
        assert snapshots.is_known_action("BEDROCK-AGENTCORE:invokeagentruntime")
        assert snapshots.is_known_action("sts:AssumeRole")
        assert not snapshots.is_known_action("bedrock-agentcore:InvokeEverything")
        assert not snapshots.is_known_action("lambda:PublishLayer")
        assert snapshots.iam_action("iam:passrole") == snapshots.iam_action("iam:PassRole")

    def test_an_action_knows_its_resource_types_and_arn_formats(self) -> None:
        action = snapshots.iam_action("bedrock-agentcore:InvokeAgentRuntimeCommand")
        assert action is not None
        assert action.qualified_name == "bedrock-agentcore:InvokeAgentRuntimeCommand"
        assert action.resource_types == ("runtime", "runtime-endpoint")
        assert "IsWrite" in action.annotations
        memory = snapshots.iam_resource_type("bedrock-agentcore", "memory")
        assert memory is not None and memory.arn_formats[0].endswith(":memory/${MemoryId}")
        assert snapshots.iam_resource_type("bedrock-agentcore", "nope") is None
        assert "bedrock-agentcore:userid" in snapshots.iam_condition_keys("bedrock-agentcore")
        assert len(snapshots.iam_actions("bedrock-agentcore")) > 200
        assert len(snapshots.iam_resource_types("bedrock-agentcore")) > 30

    def test_an_unknown_action_is_told_apart_from_one_that_takes_only_a_wildcard(self) -> None:
        scoped = snapshots.action_scope("bedrock-agentcore:InvokeAgentRuntimeCommand")
        prefix = "arn:${Partition}:bedrock-agentcore:${Region}:${Account}:runtime/${RuntimeId}"
        assert scoped.scoping is ActionScoping.RESOURCE_TYPES and scoped.known
        assert [resource.name for resource in scoped.resource_types] == [
            "runtime",
            "runtime-endpoint",
        ]
        assert scoped.arn_formats == (prefix, prefix + "/runtime-endpoint/${Name}")

        wildcard = snapshots.action_scope("ecr:GetAuthorizationToken")
        assert wildcard.scoping is ActionScoping.WILDCARD_ONLY and wildcard.known
        assert wildcard.resource_types == () and wildcard.arn_formats == ()

        unknown = snapshots.action_scope("ecr:NoSuchAction")
        assert unknown.scoping is ActionScoping.UNKNOWN and not unknown.known
        assert unknown.resource_types == () and unknown.arn_formats == ()
        # the two that used to look alike
        assert unknown != wildcard and unknown.scoping is not wildcard.scoping

        # spelt as AWS spells it when known, as asked when not
        assert snapshots.action_scope("IAM:passrole").action == "iam:PassRole"
        assert unknown.action == "ecr:NoSuchAction"
        assert not hasattr(snapshots, "action_arn_formats")
        assert not hasattr(snapshots, "action_resource_types")

    def test_every_action_is_scoped_one_way_or_the_other(self) -> None:
        counts = {scoping: 0 for scoping in ActionScoping}
        for service in snapshots.iam_services():
            for action in snapshots.iam_actions(service):
                scope = snapshots.action_scope(action.qualified_name)
                counts[scope.scoping] += 1
                assert bool(scope.resource_types) == (
                    scope.scoping is ActionScoping.RESOURCE_TYPES
                ), action.qualified_name
                # every resource type an action names is one the service defines
                assert [resource.name for resource in scope.resource_types] == list(
                    action.resource_types
                )
        assert counts[ActionScoping.UNKNOWN] == 0
        assert counts[ActionScoping.WILDCARD_ONLY] > 50
        assert counts[ActionScoping.RESOURCE_TYPES] > 500

    def test_an_operation_knows_the_actions_that_authorize_it(self) -> None:
        create = snapshots.iam_operation("bedrock-agentcore", "CreateCodeInterpreter")
        assert create is not None
        assert create.action_names == (
            "bedrock-agentcore:CreateCodeInterpreter",
            "bedrock-agentcore:TagResource",
            "iam:PassRole",
        )
        assert create.passed_to_services() == ("bedrock-agentcore.amazonaws.com",)
        (pass_role,) = (a for a in create.authorized_actions if a.qualified_name == "iam:PassRole")
        assert pass_role.context == (("iam:PassedToService", ("bedrock-agentcore.amazonaws.com",)),)

        invoke = snapshots.iam_operation("bedrock-agentcore", "InvokeCodeInterpreter")
        assert invoke is not None and invoke.passed_to_services() == ()
        assert invoke.action_names == (
            "bedrock-agentcore:InvokeCodeInterpreter",
            "bedrock-agentcore:StartCodeInterpreterSession",
        )
        # an action without an API operation of its name, and a name that is neither
        assert (
            snapshots.iam_operation("bedrock-agentcore", "ConnectBrowserAutomationStream") is None
        )
        assert snapshots.is_known_action("bedrock-agentcore:ConnectBrowserAutomationStream")
        assert snapshots.iam_operation("bedrock-agentcore", "createcodeinterpreter") is None
        assert snapshots.iam_operation("bedrock-agentcore", "NoSuchOperation") is None
        operations = snapshots.iam_operations("bedrock-agentcore")
        assert len(operations) > 200
        assert [op.name for op in operations] == sorted(op.name for op in operations)
        with pytest.raises(snapshots.UnknownServiceError, match="'logs' is not vendored"):
            snapshots.iam_operation("logs", "PutLogEvents")

    def test_an_operation_without_published_actions_says_so(self) -> None:
        """An empty list is the reference being silent, which must not read as "needs none"."""
        published = snapshots.iam_operation("bedrock-agentcore", "CreateCodeInterpreter")
        assert published is not None and published.actions_published
        silent = [
            op
            for service in snapshots.iam_services()
            for op in snapshots.iam_operations(service)
            if not op.authorized_actions
        ]
        assert silent, "the vendored reference has operations without authorizing actions"
        for op in silent:
            assert not op.actions_published and op.action_names == (), op.name
            assert op.passed_to_services() == (), op.name
        built = snapshots.IamOperation("sts", "Made", ())
        assert not built.actions_published
        documented = " ".join((snapshots.IamOperation.__doc__ or "").split())
        assert "It is not a statement that a call needs no permission" in documented

    def test_every_authorizing_action_of_a_vendored_service_is_a_known_action(self) -> None:
        for service in snapshots.iam_services():
            for op in snapshots.iam_operations(service):
                for authorized in op.authorized_actions:
                    if authorized.service in snapshots.iam_services():
                        assert snapshots.is_known_action(authorized.qualified_name), (
                            f"{service} {op.name}: {authorized.qualified_name}"
                        )

    def test_a_service_that_is_not_vendored_is_a_clear_error(self) -> None:
        with pytest.raises(snapshots.UnknownServiceError, match="'logs' is not vendored"):
            snapshots.is_known_action("logs:PutLogEvents")
        with pytest.raises(snapshots.UnknownServiceError, match="'logs' is not vendored"):
            snapshots.action_scope("logs:PutLogEvents")
        for malformed in (
            "InvokeAgentRuntime",
            "bedrock-agentcore:*",
            "s3:Get?bject",
            ":x",
            "s3:",
            None,
            7,
        ):
            for lookup in (snapshots.iam_action, snapshots.action_scope, snapshots.is_known_action):
                with pytest.raises(snapshots.ActionNameError, match="not an IAM action") as caught:
                    lookup(malformed)  # type: ignore[arg-type]
                assert isinstance(caught.value, snapshots.SnapshotError)
                assert isinstance(caught.value, ValueError)

    def test_an_action_that_names_an_undefined_resource_type_is_a_corrupt_snapshot(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real = snapshots._snapshot_json
        broken = json.loads(json.dumps(real("iam/sts.json")))
        broken["Actions"][0]["Resources"] = [{"Name": "no-such-resource-type"}]

        def read(path: str) -> dict[str, object]:
            return broken if path == "iam/sts.json" else real(path)

        monkeypatch.setattr(snapshots, "_snapshot_json", read)
        snapshots._service.cache_clear()
        try:
            with pytest.raises(snapshots.SnapshotError, match="which the file does not define"):
                snapshots.iam_actions("sts")
            del broken["Actions"][0]["Resources"]
            del broken["Operations"]
            with pytest.raises(snapshots.SnapshotError, match="has no Operations list"):
                snapshots.iam_actions("sts")
        finally:
            monkeypatch.undo()
            snapshots._service.cache_clear()
        assert snapshots.is_known_action("sts:AssumeRole")


class TestManagedPolicies:
    def test_the_required_documents_are_vendored(self) -> None:
        vendored = set(snapshots.vendored_managed_policies())
        assert FULL_POLICIES <= vendored
        assert {
            name for name in snapshots.managed_policy_names() if "AgentCore" in name
        } <= vendored

    def test_a_vendored_policy_comes_with_its_document(self) -> None:
        lookup = snapshots.managed_policy("AdministratorAccess")
        assert lookup.status is ManagedPolicyStatus.VENDORED and lookup.has_deny is False
        assert lookup.policy is not None
        assert lookup.policy.arn == "arn:aws:iam::aws:policy/AdministratorAccess"
        assert lookup.policy.version == "v1" and lookup.policy.created.startswith("2015-02-06T")
        assert lookup.policy.document["Statement"] == [
            {"Action": "*", "Effect": "Allow", "Resource": "*"}
        ]
        lookup.policy.document["Statement"].clear()  # a caller's change must not reach the cache
        assert snapshots.managed_policy("AdministratorAccess").policy == lookup.policy
        assert lookup.policy.document["Statement"]

    def test_lookup_by_arn(self) -> None:
        by_arn = snapshots.managed_policy(
            "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
        )
        assert (
            by_arn.status is ManagedPolicyStatus.VENDORED
            and by_arn.name == "AWSLambdaBasicExecutionRole"
        )
        china = snapshots.managed_policy("arn:aws-cn:iam::aws:policy/AdministratorAccess")
        assert china.status is ManagedPolicyStatus.VENDORED
        wrong_path = snapshots.managed_policy("arn:aws:iam::aws:policy/AWSLambdaBasicExecutionRole")
        assert wrong_path.status is ManagedPolicyStatus.UNKNOWN and wrong_path.has_deny is None

    def test_a_policy_that_is_only_indexed_says_whether_it_holds_a_deny(self) -> None:
        deny = snapshots.managed_policy("AWSDenyAll")
        assert (
            deny.status is ManagedPolicyStatus.INDEXED
            and deny.policy is None
            and deny.has_deny is True
        )
        allow = snapshots.managed_policy("arn:aws:iam::aws:policy/AmazonSQSFullAccess")
        assert allow.status is ManagedPolicyStatus.INDEXED and allow.has_deny is False
        assert (
            allow.index_date == snapshots.managed_policy_index_date() == snapshots.snapshot_date()
        )

    @pytest.mark.parametrize(
        "name",
        [
            "MyTeamPolicy",
            "arn:aws:iam::123456789012:policy/AdministratorAccess",
            "arn:aws:s3:::bucket",
            "",
        ],
    )
    def test_anything_else_is_unknown(self, name: str) -> None:
        lookup = snapshots.managed_policy(name)
        assert lookup.status is ManagedPolicyStatus.UNKNOWN
        assert lookup.policy is None and lookup.has_deny is None

    @pytest.mark.parametrize(
        "name",
        [
            # AWS managed policies that the reference guide does not list. The first three
            # hold Deny statements; the last was deprecated.
            "IAMAuditRootUserCredentials",
            "S3UnlockBucketPolicy",
            "arn:aws:iam::aws:policy/root-task/SQSUnlockQueuePolicy",
            "AWSLambdaReadOnlyAccess",
        ],
    )
    def test_the_index_is_not_every_aws_managed_policy(self, name: str) -> None:
        """Unknown says nothing: not "customer managed", not "no Deny".

        If AWS adds one of these to its reference guide, a refresh puts it in the index
        and this test asks for another example.
        """
        lookup = snapshots.managed_policy(name)
        assert lookup.status is ManagedPolicyStatus.UNKNOWN
        assert lookup.has_deny is None and lookup.has_deny is not False
        doc = " ".join((snapshots.managed_policy.__doc__ or "").split())
        assert "not a list of every AWS managed policy" in doc
        assert 'never as "customer managed", "grants nothing" or "holds no Deny"' in doc
        for duty in ("no reach that can be reported as definite", "at most conditional"):
            assert duty in doc

    def test_the_index_agrees_with_the_documents(self) -> None:
        names = snapshots.managed_policy_names()
        assert len(names) >= 1600 and len(set(names)) == len(names)
        with_deny = [name for name in names if snapshots.managed_policy(name).has_deny]
        assert 20 <= len(with_deny) <= 200
        for name in snapshots.vendored_managed_policies():
            lookup = snapshots.managed_policy(name)
            assert lookup.policy is not None
            statements = lookup.policy.document["Statement"]
            statements = statements if isinstance(statements, list) else [statements]
            assert lookup.has_deny == any(s["Effect"] == "Deny" for s in statements), name
            assert lookup.policy.arn.endswith("/" + name)


def test_the_package_never_reaches_for_the_network() -> None:
    package = Path(snapshots.__file__).parent
    forbidden = {
        "urllib",
        "http",
        "socket",
        "ssl",
        "requests",
        "httpx",
        "subprocess",
        "boto3",
        "botocore",
    }
    for source in sorted(package.glob("*.py")):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            assert not {name.split(".")[0] for name in names} & forbidden, source.name


def test_every_vendored_file_is_readable_through_importlib_resources() -> None:
    """What the wheel smoke test repeats against the installed package."""
    data = files("threatcode.agentcore").joinpath("data")
    assert json.loads(data.joinpath("facts.json").read_bytes())["facts"]
    assert len(facts.load_facts()) > 0
    readable = 0
    for entry in snapshots.manifest().files:
        assert data.joinpath("snapshots", *entry.path.split("/")).read_bytes()
        readable += 1
    assert readable == len(snapshots.manifest().files) >= 80

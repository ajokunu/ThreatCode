"""Further actions the service reference lists for an operation (review P1, finding 3).

The vendored IAM service reference lists, for the API operation behind some actions
the catalog counts, further actions the catalog never named: ``UpdateGateway`` with
``CreateGateway``, the two gateway target operations with ``SynchronizeGatewayTargets``,
``UpdateAgentRuntime`` with ``PassCapacityProvider``, and others outside AgentCore. A
role that held only ``UpdateGatewayTarget`` on ``gateway/*`` got definite role-level
findings. Now every such action is accounted for (``capabilities.FURTHER_ACTIONS``): a
second permission, folded in as iam:PassRole is (``access_reach.second_permission``),
or an exception that names the fact which shows it to be needed by some requests only
and puts a sentence into the capability's caveats. ``check_catalog`` fails when the
reference lists one the table does not account for, so the next refresh of the
reference cannot bring the defect back, and when an exception rests on a fact that is
missing from the registry or not verified.

Stream ACCESS-7A read AWS's documentation for every second permission that had no
fact: where a sentence says which requests need the further action, the entry is an
exception on that fact; where none does, it stays a second permission
(``TestWhatTheDocumentationDecides``). Stream ACCESS-8 held every exception to one
standard: its fact quotes AWS's documentation saying which permission an ordinary
request needs and tying the further action to a feature of the request or to another
caller, and names the operation in an iam-operation check (``marker_problems``). The
TagResource of the create operations and CreateMemory and GetMemory of CreateHarness
became second permissions; PutObject's Object Lock actions, the DynamoDB replication
actions, sts:SetSourceIdentity and the ECR pull-through-cache actions became exceptions.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import replace
from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import (
    STACK,
    allow,
    bucket,
    deny,
    get_att,
    memory,
    role,
    runtime,
    scan,
    sub,
    template,
)
from tests.test_agentcore.test_access_policy_engine import (
    TF_GATEWAY,
    TF_HARNESS,
    TF_RUNTIME,
    plan_of,
    scan_plan,
)
from threatcode.agentcore import capabilities, facts, snapshots
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import ThreatReport
from threatcode.models.threat import UNSCOPED_GRANT_RULE_PREFIX, Threat

AC = "bedrock-agentcore:"
UPDATE_TARGET = AC + "UpdateGatewayTarget"
SYNC = AC + "SynchronizeGatewayTargets"
WITHOUT_SYNC = "call-without-bedrock-agentcore-synchronizegatewaytargets"
GATEWAYS = sub(STACK + "gateway/*")


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


# -- The table and the reference ---------------------------------------------------------------


class TestTheTableAccountsForTheReference:
    def test_every_further_action_of_a_counted_action_is_accounted_for(self) -> None:
        assert capabilities.further_action_problems() == []
        assert capabilities.check_catalog() == []

    def test_a_further_action_the_next_reference_lists_is_caught(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        listed = snapshots.iam_operation

        def refreshed(service: str, name: str) -> Any:
            found = listed(service, name)
            if (service, name) == ("secretsmanager", "GetSecretValue") and found is not None:
                return snapshots.IamOperation(
                    found.service,
                    found.name,
                    (
                        *found.authorized_actions,
                        snapshots.AuthorizedAction("secretsmanager", "NewlyListed"),
                    ),
                )
            return found

        monkeypatch.setattr(snapshots, "iam_operation", refreshed)

        for problems in (capabilities.further_action_problems(), capabilities.check_catalog()):
            assert any("secretsmanager:NewlyListed" in problem for problem in problems)

    def test_a_removed_entry_is_caught(self, monkeypatch: pytest.MonkeyPatch) -> None:
        kept = tuple(item for item in capabilities.FURTHER_ACTIONS if item.further != SYNC)
        monkeypatch.setattr(
            capabilities,
            "_FURTHER_OF",
            {
                action.lower(): tuple(item for item in kept if item.action == action)
                for action in dict.fromkeys(item.action for item in kept)
            },
        )

        problems = capabilities.further_action_problems()
        assert any(SYNC in problem and UPDATE_TARGET in problem for problem in problems)

    def test_an_exception_rests_on_a_verified_fact_and_is_a_caveat_of_its_capabilities(
        self,
    ) -> None:
        registry = facts.load_facts()
        exceptions = [item for item in capabilities.FURTHER_ACTIONS if not item.second]
        assert exceptions
        for item in exceptions:
            assert registry.is_verified(item.some_requests), item
            assert item.some_requests in item.caveat
            for capability in capabilities.capabilities_naming(item.action):
                assert item.caveat in capability.caveats, (capability.id, item.further)

    def test_the_reviewers_four_are_second_permissions(self) -> None:
        seconds = {
            (item.action, item.further) for item in capabilities.FURTHER_ACTIONS if item.second
        }
        assert {
            (AC + "UpdateGateway", AC + "CreateGateway"),
            (AC + "CreateGatewayTarget", SYNC),
            (UPDATE_TARGET, SYNC),
            (AC + "UpdateAgentRuntime", AC + "PassCapacityProvider"),
        } <= seconds


# -- Through the engine ------------------------------------------------------------------------


def gateway_stack(*statements: dict[str, Any]) -> dict[str, Any]:
    """An agent whose role holds ``statements``, and a gateway of another role."""
    return template(
        Role=role(*statements),
        Agent=runtime("Role"),
        GatewayRole=role(),
        Gateway={
            "Type": "AWS::BedrockAgentCore::Gateway",
            "Properties": {
                "Name": "tools-gateway",
                "AuthorizerType": "AWS_IAM",
                "ProtocolType": "MCP",
                "RoleArn": get_att("GatewayRole", "Arn"),
            },
        },
    )


def tampering(report: ThreatReport) -> dict[str, Threat]:
    """The control.tamper findings, by the role or by entry and target."""
    found: dict[str, Threat] = {}
    for threat in report.threats:
        if threat.metadata.get("capability") != "control.tamper":
            continue
        if threat.path is not None:
            found[f"{threat.path.entry}->{threat.path.target}"] = threat
        elif threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX):
            found[threat.resource_address] = threat
    return found


def open_points(threat: Threat) -> list[str]:
    if threat.path is not None:
        return [a.subject for hop in threat.path.hops for a in hop.assumptions]
    return [entry["subject"] for entry in threat.metadata.get("assumptions", [])]


def cited(threat: Threat) -> list[str]:
    if threat.path is not None:
        return [e.action for hop in threat.path.hops for e in hop.evidence]
    return [entry["action"] for entry in threat.metadata["evidence"]]


class TestAGatewayTargetUpdate:
    def test_alone_it_is_conditional_on_the_path_and_the_role_alike(
        self, engine: HybridEngine
    ) -> None:
        found = tampering(scan(engine, gateway_stack(allow(UPDATE_TARGET, GATEWAYS))))

        for key in ("Agent->Gateway", "Role"):
            assert found[key].metadata["certainty"] == "conditional", key
            assert open_points(found[key]) == [WITHOUT_SYNC], key
            assert cited(found[key]) == [UPDATE_TARGET]
        assert "accepted without bedrock-agentcore:SynchronizeGatewayTargets" in (
            found["Role"].description
        )

    def test_with_the_further_action_it_is_definite_and_cites_both(
        self, engine: HybridEngine
    ) -> None:
        found = tampering(scan(engine, gateway_stack(allow([UPDATE_TARGET, SYNC], GATEWAYS))))

        for key in ("Agent->Gateway", "Role"):
            assert found[key].metadata["certainty"] == "definite", key
            assert open_points(found[key]) == []
            assert cited(found[key]) == [UPDATE_TARGET, SYNC]

    def test_the_further_action_on_some_gateways_only_is_cited_and_conditional(
        self, engine: HybridEngine
    ) -> None:
        """On a role-level finding the further action has to hold on every gateway."""
        data = gateway_stack(
            allow(UPDATE_TARGET, GATEWAYS),
            allow(SYNC, sub("${Gateway.GatewayArn}")),
        )
        found = tampering(scan(engine, data))

        assert found["Agent->Gateway"].metadata["certainty"] == "definite"
        assert found["Role"].metadata["certainty"] == "conditional"
        assert open_points(found["Role"]) == [WITHOUT_SYNC]

    @pytest.mark.parametrize("granted", [False, True])
    def test_in_a_plan_the_further_action_is_asked_as_well(
        self, engine: HybridEngine, granted: bool
    ) -> None:
        """Nothing in a plan that creates the role is certain, so the point stays named.

        Where the role holds the further action it is cited beside the grant, with
        what it rests on; where it does not, nothing is cited for it.
        """
        actions = (UPDATE_TARGET, SYNC) if granted else (UPDATE_TARGET,)
        found = tampering(scan_plan(engine, plan_of("AWS_IAM", actions=actions)))

        for entry in (TF_RUNTIME, TF_HARNESS):
            threat = found[f"{entry}->{TF_GATEWAY}"]
            assert threat.metadata["certainty"] == "conditional"
            assert WITHOUT_SYNC in open_points(threat), entry
            assert (SYNC in cited(threat)) is granted


ASSUME = "sts:AssumeRole"
FURTHER_OF_ASSUME = [item.further for item in capabilities.second_permissions(ASSUME)]


def assuming(*trusted: str) -> dict[str, Any]:
    """An agent whose role may do anything in STS, and a role that trusts it for ``trusted``.

    The role reads a secret the agent's own role cannot, so the path to it goes through
    the role.
    """
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": get_att("Role", "Arn")},
                "Action": list(trusted),
            }
        ],
    }
    admin: dict[str, Any] = {
        "AssumeRolePolicyDocument": trust,
        "Policies": [
            {
                "PolicyName": "vault",
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        allow("secretsmanager:GetSecretValue", {"Ref": "Vault"}),
                    ],
                },
            }
        ],
    }
    return template(
        Role=role(allow("sts:*", "*")),
        Agent=runtime("Role"),
        Admin={"Type": "AWS::IAM::Role", "Properties": admin},
        Vault={"Type": "AWS::SecretsManager::Secret", "Properties": {"Name": "vault"}},
    )


def assumed(report: ThreatReport) -> Any:
    """The hop into Admin on the agent's path to the vault through it."""
    (found,) = [
        hop
        for threat in report.threats
        if threat.path is not None and threat.path.target == "Vault"
        for hop in threat.path.hops
        if hop.capability == "sts.assume" and hop.destination == "Admin"
    ]
    return found


def hop_points(hop: Any) -> list[str]:
    return [assumption.subject for assumption in hop.assumptions]


class TestTheFurtherActionsOfAssumeRole:
    def test_a_trust_policy_that_allows_only_assume_role_is_definite(
        self, engine: HybridEngine
    ) -> None:
        """No further action of sts:AssumeRole is asked of the trust policy (stream ACCESS-8).

        sts:TagSession, sts:SetContext and sts:SetSourceIdentity are needed only by a
        request that passes session tags, a context assertion or a source identity; the
        caveats of sts.assume name the one state the input cannot show, a session that
        already carries a source identity.
        """
        assert FURTHER_OF_ASSUME == []
        report = scan(engine, assuming(ASSUME))
        hop = assumed(report)

        assert hop.certainty.value == "definite"
        assert hop_points(hop) == []
        (caveat,) = [
            item.caveat
            for item in capabilities.further_actions(ASSUME)
            if item.further == "sts:SetSourceIdentity"
        ]
        assert "already carries a source identity" in caveat
        (threat,) = [
            threat
            for threat in report.threats
            if threat.path is None and threat.metadata.get("capability") == "sts.assume"
        ]
        assert caveat in threat.metadata["caveats"]


# -- What AWS's documentation decides (streams ACCESS-7A and ACCESS-8) -----------------------

S3 = "arn:aws:s3:::*/*"
TABLES = sub("arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/*")
MEMORIES = sub(STACK + "memory/*")
# Each exception, with the fact that records the sentences of AWS's documentation
EXCEPTIONS: dict[tuple[str, str], str] = {
    (AC + "InvokeAgentRuntime", AC + "InvokeAgentRuntimeForUser"): "iam.agentcore.invoke-for-user",
    **{
        (AC + written, AC + "UpdateMemoryRecordExpirySpecification"): "iam.agentcore.record-expiry"
        for written in ("BatchCreateMemoryRecords", "BatchUpdateMemoryRecords")
    },
    (ASSUME, "sts:TagSession"): "iam.sts.session-tags",
    (ASSUME, "sts:SetContext"): "iam.sts.set-context",
    (ASSUME, "sts:SetSourceIdentity"): "iam.sts.source-identity",
    **{
        ("s3:GetObject", "s3:" + further): "iam.s3.get-object-permissions"
        for further in (
            "GetObjectVersion",
            "GetObjectTagging",
            "GetObjectLegalHold",
            "GetObjectRetention",
        )
    },
    **{
        ("s3:PutObject", "s3:" + further): "iam.s3.put-object-permissions"
        for further in (
            "PutObjectAcl",
            "PutObjectTagging",
            "PutObjectLegalHold",
            "PutObjectRetention",
        )
    },
    ("s3:DeleteObject", "s3:BypassGovernanceRetention"): "iam.s3.delete-object-permissions",
    **{
        ("s3:" + name, "s3-object-lambda:" + name): "iam.s3-object-lambda.access-points"
        for name in ("GetObject", "PutObject", "DeleteObject")
    },
    **{
        ("dynamodb:" + name, "dynamodb:" + further): "iam.dynamodb.replication-permissions"
        for name, further in (
            ("GetItem", "ReadDataForReplication"),
            ("Scan", "ReadDataForReplication"),
            ("PutItem", "WriteDataForReplication"),
            ("DeleteItem", "WriteDataForReplication"),
        )
    },
    ("ecr:BatchGetImage", "ecr:BatchImportUpstreamImage"): "iam.ecr.pull-through-cache",
    ("ecr:BatchGetImage", "ecr:CreateRepository"): "iam.ecr.pull-through-cache",
    ("ecr:GetDownloadUrlForLayer", "ecr:BatchImportUpstreamImage"): "iam.ecr.pull-through-cache",
    ("ecr:BatchGetImage", "ecr:TagResource"): "iam.ecr.creation-template-tags",
}
CREATES = (
    "CreateAgentRuntime",
    "CreateAgentRuntimeEndpoint",
    "CreateWorkloadIdentity",
    "CreateHarness",
    "CreateCodeInterpreter",
    "CreateBrowser",
)
# What stays a second permission: no sentence read decides it; a CreateHarness of the
# default kind makes a memory; or (s3:DeleteObjectVersion) an explicit Deny of it fails
# deletes that do not need it
HARNESS_MEMORY = {
    (AC + "CreateHarness", AC + "CreateMemory"),
    (AC + "CreateHarness", AC + "GetMemory"),
}
SECONDS = {
    *HARNESS_MEMORY,
    *((AC + created, AC + "TagResource") for created in CREATES),
    (AC + "UpdateAgentRuntime", AC + "PassCapacityProvider"),
    (AC + "CreateAgentRuntime", AC + "PassCapacityProvider"),
    (AC + "UpdateGateway", AC + "CreateGateway"),
    (AC + "CreateGatewayTarget", SYNC),
    (UPDATE_TARGET, SYNC),
    ("s3:DeleteObject", "s3:DeleteObjectVersion"),
}


def marker_problems(item: capabilities.FurtherAction) -> list[str]:
    """Why the fact of an exception does not show when its further action is needed.

    Review Q2, finding 4: the fact itself, not the caveat, has to say it. The marker is
    an iam-operation check of the counted action's operation that lists the further
    action, which the validators hold to the vendored service reference; the fact is
    verified, and its source is AWS's documentation with a quoted sentence. A fact
    about something else that a caveat happens to name (``iam.ecr.pull``, the
    project's note in the BeyondTrust fact) has no such check or no such source.
    """
    found = facts.load_facts().get(item.some_requests)
    if found is None or not found.verified:
        return [f"{item.some_requests} is no verified fact"]
    problems: list[str] = []
    if not str(found.source).startswith("https://docs.aws.amazon.com/"):
        problems.append(f"{item.some_requests} is not from AWS's documentation")
    if '"' not in str(found.evidence):
        problems.append(f"{item.some_requests} quotes no sentence")
    service, _, name = item.action.partition(":")
    marks = [
        check
        for check in found.checks
        if check.kind == "iam-operation"
        and (check.get("service"), check.get("operation")) == (service, name)
        and item.further in check.get("actions")
    ]
    if not marks:
        problems.append(f"{item.some_requests} has no iam-operation check of {item.action}")
    return problems


class TestWhatTheDocumentationDecides:
    def test_the_second_permissions_are_the_ones_no_sentence_decides(self) -> None:
        seconds = {
            (item.action, item.further) for item in capabilities.FURTHER_ACTIONS if item.second
        }
        assert seconds == SECONDS

    def test_each_exception_names_the_fact_of_its_sentences(self) -> None:
        recorded = {
            (item.action, item.further): item.some_requests
            for item in capabilities.FURTHER_ACTIONS
            if not item.second
        }
        assert recorded == EXCEPTIONS

    def test_every_exception_rests_on_a_fact_about_when_its_further_action_is_needed(
        self,
    ) -> None:
        exceptions = [item for item in capabilities.FURTHER_ACTIONS if not item.second]
        assert exceptions
        for item in exceptions:
            assert marker_problems(item) == [], item

    @pytest.mark.parametrize(
        ("further", "fact_id"),
        [
            ("ecr:TagResource", "iam.ecr.pull"),
            ("ecr:CreateRepository", "iam.ecr.pull"),
            (AC + "TagResource", "iam.agentcore.operation-actions"),
            (AC + "GetMemory", "research.beyondtrust.new-resource-permissions"),
        ],
    )
    def test_the_facts_review_q2_found_wanting_fail_it(self, further: str, fact_id: str) -> None:
        """The exceptions review Q2 named, on the facts they cited then, are caught."""
        (item,) = [
            entry
            for entry in capabilities.FURTHER_ACTIONS
            if entry.further == further
            and entry.action in ("ecr:BatchGetImage", AC + "CreateHarness")
        ]
        then = replace(item, some_requests=fact_id, caveat=f"Not asked for (fact {fact_id}).")

        assert marker_problems(then)

    @pytest.mark.parametrize(
        ("policy", "pulls", "lacks"),
        [
            (
                "AmazonEC2ContainerRegistryReadOnly",
                ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
                ["ecr:BatchImportUpstreamImage", "ecr:CreateRepository", "ecr:TagResource"],
            ),
            (
                "AmazonEC2ContainerRegistryPullOnly",
                ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchImportUpstreamImage"],
                ["ecr:CreateRepository", "ecr:TagResource"],
            ),
        ],
    )
    def test_the_managed_policies_aws_says_pull_images_allow_no_further_action(
        self, policy: str, pulls: list[str], lacks: list[str]
    ) -> None:
        """What the ECR facts say of the vendored policies, read from the policies."""
        found = snapshots.managed_policy(policy).policy
        assert found is not None
        allowed = [
            pattern.lower()
            for statement in found.document["Statement"]
            if statement["Effect"] == "Allow"
            for pattern in (
                [statement["Action"]]
                if isinstance(statement["Action"], str)
                else statement["Action"]
            )
        ]
        for action in pulls:
            assert any(fnmatch.fnmatchcase(action.lower(), pattern) for pattern in allowed)
        for action in lacks:
            assert not any(fnmatch.fnmatchcase(action.lower(), pattern) for pattern in allowed)

    @pytest.mark.parametrize(
        ("action", "further", "said", "fact_id"),
        [
            (
                "s3:DeleteObject",
                "s3:DeleteObjectVersion",
                "explicit Deny of it in a bucket policy",
                "iam.s3.delete-object-permissions",
            ),
            *(
                (
                    action,
                    further,
                    "omits the memory configuration",
                    "iam.agentcore.harness-managed-memory",
                )
                for action, further in sorted(HARNESS_MEMORY)
            ),
        ],
    )
    def test_a_second_permission_aws_speaks_of_says_what_aws_says(
        self, action: str, further: str, said: str, fact_id: str
    ) -> None:
        (point,) = [
            item.without
            for item in capabilities.second_permissions(action)
            if item.further == further
        ]
        assert said in point.text
        assert "only some requests" not in point.text
        assert fact_id in point.facts

    def test_the_other_second_permissions_say_that_nothing_read_decides_them(self) -> None:
        for action, further in SECONDS:
            (point,) = [
                item.without
                for item in capabilities.second_permissions(action)
                if item.further == further
            ]
            if point.facts == ("iam.agentcore.operation-actions",):
                assert point.text.endswith(
                    "and no source read shows that only some requests need it."
                ), further

    @pytest.mark.parametrize(
        ("fact_id", "problem"),
        [
            ("iam.no-such-fact", "the registry has no fact iam.no-such-fact"),
            (
                "iam.agentcore.unlisted-action-scoped-grant",
                "the fact iam.agentcore.unlisted-action-scoped-grant is not verified",
            ),
        ],
    )
    def test_an_exception_on_a_missing_or_unverified_fact_is_caught(
        self, monkeypatch: pytest.MonkeyPatch, fact_id: str, problem: str
    ) -> None:
        for_user = AC + "InvokeAgentRuntimeForUser"
        changed = tuple(
            replace(item, some_requests=fact_id, caveat=f"Not asked for (fact {fact_id}).")
            if item.further == for_user
            else item
            for item in capabilities.FURTHER_ACTIONS
        )
        monkeypatch.setattr(capabilities, "FURTHER_ACTIONS", changed)

        for problems in (capabilities.further_action_problems(), capabilities.check_catalog()):
            assert any(for_user in found and problem in found for found in problems), problems


def data_stack(*statements: dict[str, Any]) -> dict[str, Any]:
    """An agent whose role holds ``statements``, a bucket, a table and a memory."""
    return template(
        Role=role(*statements),
        Agent=runtime("Role"),
        Data=bucket("agent-data"),
        Orders={
            "Type": "AWS::DynamoDB::Table",
            "Properties": {
                "TableName": "orders",
                "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
                "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
                "BillingMode": "PAY_PER_REQUEST",
            },
        },
        Notes=memory(),
    )


def found_paths(report: ThreatReport) -> dict[tuple[str, str], Threat]:
    return {
        (threat.path.target, threat.path.capability): threat
        for threat in report.threats
        if threat.path is not None
    }


class TestThroughTheEngine:
    @pytest.mark.parametrize(
        ("action", "on", "target", "capability"),
        [
            ("s3:GetObject", S3, "Data", "data.read"),
            ("s3:PutObject", S3, "Data", "data.write"),
            ("dynamodb:GetItem", TABLES, "Orders", "data.read"),
            ("dynamodb:Scan", TABLES, "Orders", "data.read"),
            ("dynamodb:PutItem", TABLES, "Orders", "data.write"),
            ("dynamodb:DeleteItem", TABLES, "Orders", "data.write"),
            (AC + "BatchCreateMemoryRecords", MEMORIES, "Notes", "memory.write"),
            (AC + "BatchUpdateMemoryRecords", MEMORIES, "Notes", "memory.write"),
        ],
    )
    def test_the_counted_action_alone_is_definite_and_names_the_exception(
        self, engine: HybridEngine, action: str, on: object, target: str, capability: str
    ) -> None:
        threat = found_paths(scan(engine, data_stack(allow(action, on))))[(target, capability)]

        assert threat.metadata["certainty"] == "definite"
        assert open_points(threat) == []
        assert cited(threat) == [action]
        named = [item.caveat for item in capabilities.further_actions(action) if not item.second]
        assert named and set(named) <= set(threat.metadata["caveats"])

    def test_an_s3_delete_alone_still_rests_on_its_second_permission(
        self, engine: HybridEngine
    ) -> None:
        threat = found_paths(scan(engine, data_stack(allow("s3:DeleteObject", S3))))[
            ("Data", "data.write")
        ]

        assert threat.metadata["certainty"] == "conditional"
        assert open_points(threat) == ["call-without-s3-deleteobjectversion"]

    def test_a_deny_of_an_exception_in_the_role_changes_nothing(self, engine: HybridEngine) -> None:
        report = scan(engine, data_stack(allow("s3:*", S3), deny("s3:GetObjectVersion", S3)))

        assert found_paths(report)[("Data", "data.read")].metadata["certainty"] == "definite"

    def test_a_deny_of_a_second_permission_in_a_resource_policy_leaves_it_conditional(
        self, engine: HybridEngine
    ) -> None:
        """The target's resource policy has to admit the second permission as well."""
        data = gateway_stack(allow([UPDATE_TARGET, SYNC], GATEWAYS))
        document = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Principal": "*", "Action": SYNC, "Resource": "*"}],
        }
        data["Resources"]["GatewayPolicy"] = {
            "Type": "AWS::BedrockAgentCore::ResourcePolicy",
            "Properties": {
                "ResourceArn": get_att("Gateway", "GatewayArn"),
                "Policy": json.dumps(document),
            },
        }

        threat = tampering(scan(engine, data))["Agent->Gateway"]

        assert threat.metadata["certainty"] == "conditional"
        assert WITHOUT_SYNC in open_points(threat)


# -- The second permissions of a create (stream ACCESS-8): recorded, not yet asked --------------

NOT_ASKED = {
    (AC + "CreateAgentRuntime", AC + "PassCapacityProvider"),
    *HARNESS_MEMORY,
    *((AC + created, AC + "TagResource") for created in CREATES),
}
INTERPRETER = [
    AC + "CreateCodeInterpreter",
    AC + "StartCodeInterpreterSession",
    AC + "InvokeCodeInterpreter",
    "iam:PassRole",
]


def creating(*actions: str) -> Threat:
    """The role-level finding of iam.pass_role_create for a role that holds ``actions``."""
    report = scan(
        HybridEngine(), template(Role=role(allow(list(actions), "*")), Agent=runtime("Role"))
    )
    (found,) = [
        threat
        for threat in report.threats
        if threat.path is None and threat.metadata.get("capability") == "iam.pass_role_create"
    ]
    return found


class TestTheSecondPermissionsOfACreate:
    def test_these_are_the_second_permissions_of_an_action_asked_beside_the_target(
        self,
    ) -> None:
        """A create is asked beside the target (``On.NEW_RESOURCE``), and the analysis
        folds second permissions only into actions asked on the target, so these are
        recorded and not yet asked (docs/agentcore.md, "Known limits")."""
        on_target = {
            action.lower()
            for item in capabilities.CAPABILITIES
            for requirement in item.needs
            if requirement.on is capabilities.On.TARGET
            for action in requirement.any_of
        }
        beside = {
            (item.action, item.further)
            for item in capabilities.FURTHER_ACTIONS
            if item.second and item.action.lower() not in on_target
        }
        assert beside == NOT_ASKED

    @pytest.mark.xfail(
        strict=True,
        raises=AssertionError,
        reason=(
            "RoleReaches._way does not fold the second permissions of an action asked "
            "beside the target; remove this mark when it does"
        ),
    )
    def test_a_code_interpreter_create_without_tag_resource_is_conditional(self) -> None:
        threat = creating(*INTERPRETER)

        assert threat.metadata["certainty"] == "conditional"
        points = [entry["subject"] for entry in threat.metadata.get("assumptions", [])]
        assert "call-without-bedrock-agentcore-tagresource" in points

    @pytest.mark.xfail(
        strict=True,
        raises=AssertionError,
        reason=(
            "RoleReaches._way does not fold the second permissions of an action asked "
            "beside the target; remove this mark when it does"
        ),
    )
    def test_a_harness_create_without_create_memory_is_conditional(self) -> None:
        threat = creating(
            AC + "CreateHarness",
            AC + "CreateAgentRuntime",
            AC + "CreateAgentRuntimeEndpoint",
            AC + "CreateWorkloadIdentity",
            AC + "GetAgentRuntime",
            AC + "InvokeAgentRuntimeCommand",
            AC + "TagResource",
            AC + "GetMemory",
            "iam:PassRole",
        )

        assert threat.metadata["certainty"] == "conditional"
        points = [entry["subject"] for entry in threat.metadata.get("assumptions", [])]
        assert "call-without-bedrock-agentcore-creatememory" in points

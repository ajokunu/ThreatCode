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
(``TestWhatTheDocumentationDecides``).
"""

from __future__ import annotations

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
    def test_a_trust_policy_that_allows_only_assume_role_leaves_the_source_identity_open(
        self, engine: HybridEngine
    ) -> None:
        """The second permission is asked of the trust policy, as sts:AssumeRole is.

        sts:TagSession and sts:SetContext are not asked: only a request that passes
        session tags or a context assertion needs them.
        """
        hop = assumed(scan(engine, assuming(ASSUME)))

        assert hop.certainty.value == "conditional"
        assert hop_points(hop) == ["call-without-sts-setsourceidentity"]

    def test_a_trust_policy_that_allows_them_all_is_definite(self, engine: HybridEngine) -> None:
        assert FURTHER_OF_ASSUME == ["sts:SetSourceIdentity"]
        hop = assumed(scan(engine, assuming(ASSUME, *FURTHER_OF_ASSUME)))

        assert hop.certainty.value == "definite"
        assert hop_points(hop) == []


# -- What AWS's documentation decides (stream ACCESS-7A) ---------------------------------------

S3 = "arn:aws:s3:::*/*"
TABLES = sub("arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/*")
MEMORIES = sub(STACK + "memory/*")
# Each exception, with the fact that records the sentence of AWS's documentation
EXCEPTIONS: dict[tuple[str, str], str] = {
    (AC + "InvokeAgentRuntime", AC + "InvokeAgentRuntimeForUser"): "iam.agentcore.invoke-for-user",
    **{
        (AC + written, AC + "UpdateMemoryRecordExpirySpecification"): "iam.agentcore.record-expiry"
        for written in ("BatchCreateMemoryRecords", "BatchUpdateMemoryRecords")
    },
    (ASSUME, "sts:TagSession"): "iam.sts.session-tags",
    (ASSUME, "sts:SetContext"): "iam.sts.set-context",
    **{
        ("s3:GetObject", "s3:" + further): "iam.s3.get-object-permissions"
        for further in (
            "GetObjectVersion",
            "GetObjectTagging",
            "GetObjectLegalHold",
            "GetObjectRetention",
        )
    },
    ("s3:PutObject", "s3:PutObjectAcl"): "iam.s3.put-object-permissions",
    ("s3:PutObject", "s3:PutObjectTagging"): "iam.s3.put-object-permissions",
    ("s3:DeleteObject", "s3:BypassGovernanceRetention"): "iam.s3.delete-object-permissions",
    **{
        ("s3:" + name, "s3-object-lambda:" + name): "iam.s3-object-lambda.access-points"
        for name in ("GetObject", "PutObject", "DeleteObject")
    },
}
# What stays a second permission: no sentence read decides it, or (s3:DeleteObjectVersion)
# an explicit Deny of it fails deletes that do not need it
REPLICATION = {
    ("dynamodb:GetItem", "dynamodb:ReadDataForReplication"),
    ("dynamodb:Scan", "dynamodb:ReadDataForReplication"),
    ("dynamodb:PutItem", "dynamodb:WriteDataForReplication"),
    ("dynamodb:DeleteItem", "dynamodb:WriteDataForReplication"),
}
SECONDS = {
    *REPLICATION,
    (AC + "UpdateAgentRuntime", AC + "PassCapacityProvider"),
    (AC + "UpdateGateway", AC + "CreateGateway"),
    (AC + "CreateGatewayTarget", SYNC),
    (UPDATE_TARGET, SYNC),
    (ASSUME, "sts:SetSourceIdentity"),
    ("s3:PutObject", "s3:PutObjectLegalHold"),
    ("s3:PutObject", "s3:PutObjectRetention"),
    ("s3:DeleteObject", "s3:DeleteObjectVersion"),
}


class TestWhatTheDocumentationDecides:
    def test_the_second_permissions_are_the_ones_no_sentence_decides(self) -> None:
        seconds = {
            (item.action, item.further) for item in capabilities.FURTHER_ACTIONS if item.second
        }
        assert seconds == SECONDS

    def test_each_exception_names_the_fact_of_its_sentence(self) -> None:
        recorded = {
            (item.action, item.further): item.some_requests
            for item in capabilities.FURTHER_ACTIONS
            if item.some_requests in set(EXCEPTIONS.values())
        }
        assert recorded == EXCEPTIONS

    def test_every_fact_quotes_a_page_of_aws_documentation_read_today_or_later(self) -> None:
        registry = facts.load_facts()
        for fact_id in set(EXCEPTIONS.values()):
            found = registry.get(fact_id)
            assert found is not None and found.verified, fact_id
            for reference in found.all_references:
                assert reference.source.startswith("https://docs.aws.amazon.com/"), fact_id
                assert reference.checked >= "2026-11-24", fact_id
            assert '"' in str(found.evidence), f"{fact_id}: the evidence quotes the sentence"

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
                    "replication service principal",
                    "iam.dynamodb.replication-permissions",
                )
                for action, further in sorted(REPLICATION)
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

    @pytest.mark.parametrize(
        ("action", "points"),
        [
            (
                "s3:PutObject",
                ["call-without-s3-putobjectlegalhold", "call-without-s3-putobjectretention"],
            ),
            ("s3:DeleteObject", ["call-without-s3-deleteobjectversion"]),
        ],
    )
    def test_an_s3_write_alone_still_rests_on_its_second_permissions(
        self, engine: HybridEngine, action: str, points: list[str]
    ) -> None:
        threat = found_paths(scan(engine, data_stack(allow(action, S3))))[("Data", "data.write")]

        assert threat.metadata["certainty"] == "conditional"
        assert open_points(threat) == points

    @pytest.mark.parametrize(
        ("action", "capability", "point"),
        [
            ("dynamodb:GetItem", "data.read", "call-without-dynamodb-readdataforreplication"),
            ("dynamodb:Scan", "data.read", "call-without-dynamodb-readdataforreplication"),
            ("dynamodb:PutItem", "data.write", "call-without-dynamodb-writedataforreplication"),
            ("dynamodb:DeleteItem", "data.write", "call-without-dynamodb-writedataforreplication"),
        ],
    )
    def test_a_dynamodb_call_alone_rests_on_the_replication_action(
        self, engine: HybridEngine, action: str, capability: str, point: str
    ) -> None:
        report = scan(engine, data_stack(allow(action, TABLES)))
        threat = found_paths(report)[("Orders", capability)]

        assert threat.metadata["certainty"] == "conditional"
        assert open_points(threat) == [point]

    def test_a_dynamodb_read_with_the_replication_action_is_definite(
        self, engine: HybridEngine
    ) -> None:
        actions = ["dynamodb:GetItem", "dynamodb:ReadDataForReplication"]

        report = scan(engine, data_stack(allow(actions, TABLES)))

        assert found_paths(report)[("Orders", "data.read")].metadata["certainty"] == "definite"

    def test_an_s3_write_with_its_second_permissions_is_definite(
        self, engine: HybridEngine
    ) -> None:
        actions = ["s3:PutObject", "s3:PutObjectLegalHold", "s3:PutObjectRetention"]

        threat = found_paths(scan(engine, data_stack(allow(actions, S3))))[("Data", "data.write")]

        assert threat.metadata["certainty"] == "definite"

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

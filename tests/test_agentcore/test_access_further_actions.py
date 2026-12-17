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
    role_findings,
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
from tests.test_agentcore.test_access_policy_spellings import _plan as edited_plan
from threatcode.agentcore import access_catalog, capabilities, facts, snapshots
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import ThreatReport
from threatcode.models.threat import UNSCOPED_GRANT_RULE_PREFIX, Threat

EXCEPTION = capabilities.FurtherKind.EXCEPTION
DENY_ONLY = capabilities.FurtherKind.DENY_ONLY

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
        assert {item.kind for item in exceptions} == {EXCEPTION, DENY_ONLY}
        for item in exceptions:
            assert registry.is_verified(item.fact), item
            assert item.fact in item.caveat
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
        if threat.agent_path is not None:
            found[f"{threat.agent_path.entry}->{threat.agent_path.target}"] = threat
        elif threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX):
            found[threat.resource_address] = threat
    return found


def open_points(threat: Threat) -> list[str]:
    if threat.agent_path is not None:
        return [a.subject for hop in threat.agent_path.hops for a in hop.assumptions]
    return [entry["subject"] for entry in threat.metadata.get("assumptions", [])]


def cited(threat: Threat) -> list[str]:
    if threat.agent_path is not None:
        return [e.action for hop in threat.agent_path.hops for e in hop.evidence]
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
        if threat.agent_path is not None and threat.agent_path.target == "Vault"
        for hop in threat.agent_path.hops
        if hop.capability == "sts.assume" and hop.destination == "Admin"
    ]
    return found


def hop_points(hop: Any) -> list[str]:
    return [assumption.subject for assumption in hop.assumptions]


def _quoted(fact_id: str) -> list[str]:
    """The evidence of a fact and of each of its references, in order."""
    found = facts.load_facts().get(fact_id)
    assert found is not None and found.verified
    return [str(found.evidence), *(str(reference.evidence) for reference in found.references)]


class TestTheSentencesReviewRAsked:
    """Review R, findings 3, 4 and 6: what the facts quote, and what their notes say."""

    def test_session_tags_quote_the_general_sentence_and_the_transitive_state(self) -> None:
        quoted = _quoted("iam.sts.session-tags")
        assert "you must have the following permissions-only action in your policy" in quoted[0]
        assert "This action must be allowed before" not in " ".join(quoted)
        assert any("permissions necessary to pass session tags" in text for text in quoted)
        assert any("inherits any transitive session tags" in text for text in quoted)
        (item,) = [
            entry
            for entry in capabilities.further_actions(ASSUME)
            if entry.further == "sts:TagSession"
        ]
        assert "already carries transitive session tags" in item.caveat

    def test_source_identity_quotes_how_the_chaining_sentence_ends(self) -> None:
        quoted = _quoted("iam.sts.source-identity")
        assert any("Otherwise, the assume role operation will fail." in text for text in quoted)
        assert any("persists when a role is used to assume another role" in text for text in quoted)
        found = facts.load_facts().get("iam.sts.source-identity")
        assert found is not None and "the project's reading" in str(found.note)
        (item,) = [
            entry
            for entry in capabilities.further_actions(ASSUME)
            if entry.further == "sts:SetSourceIdentity"
        ]
        assert "this project's reading" in item.caveat

    def test_the_memory_listings_cite_what_their_responses_hold(self) -> None:
        found = facts.load_facts().get("iam.agentcore.memory-actions")
        assert found is not None
        sources = {
            str(reference.source).rsplit("/", 1)[-1]: reference for reference in found.references
        }
        assert "actorId, createdAt, sessionId" in str(sources["API_ListSessions.html"].evidence)
        assert "actorId" in str(sources["API_ListActors.html"].evidence)
        assert "by their API reference pages" in str(found.note)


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
            if threat.agent_path is None and threat.metadata.get("capability") == "sts.assume"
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
# What stays a second permission: no sentence read decides it, or a CreateHarness of the
# default kind makes a memory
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
}
# Needed by no request, but an explicit Deny of it still stops the action (review R,
# finding 2): s3:DeleteObjectVersion beside a delete that names no version
DENY_ONLIES: dict[tuple[str, str], str] = {
    ("s3:DeleteObject", "s3:DeleteObjectVersion"): "iam.s3.delete-object-permissions",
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
    found = facts.load_facts().get(item.fact)
    if found is None or not found.verified:
        return [f"{item.fact} is no verified fact"]
    problems: list[str] = []
    if not str(found.source).startswith("https://docs.aws.amazon.com/"):
        problems.append(f"{item.fact} is not from AWS's documentation")
    if '"' not in str(found.evidence):
        problems.append(f"{item.fact} quotes no sentence")
    service, _, name = item.action.partition(":")
    checks = [
        check
        for check in found.checks
        if check.kind == "iam-operation"
        and (check.get("service"), check.get("operation")) == (service, name)
    ]
    if not checks:
        problems.append(f"{item.fact} has no iam-operation check of {item.action}")
    elif not any(item.further in (check.get("further") or ()) for check in checks):
        # Review R, finding 4: the operation lists every further action, so the check
        # has to name the ones the fact is about
        problems.append(f"{item.fact} is not about {item.further} of {item.action}")
    return problems


class TestWhatTheDocumentationDecides:
    def test_the_second_permissions_are_the_ones_no_sentence_decides(self) -> None:
        seconds = {
            (item.action, item.further) for item in capabilities.FURTHER_ACTIONS if item.second
        }
        assert seconds == SECONDS

    def test_each_exception_names_the_fact_of_its_sentences(self) -> None:
        recorded = {
            (item.action, item.further): item.fact
            for item in capabilities.FURTHER_ACTIONS
            if item.kind is EXCEPTION
        }
        assert recorded == EXCEPTIONS

    def test_each_deny_only_entry_names_the_fact_of_both_halves(self) -> None:
        recorded = {
            (item.action, item.further): item.fact
            for item in capabilities.FURTHER_ACTIONS
            if item.kind is DENY_ONLY
        }
        assert recorded == DENY_ONLIES
        for (action, further), fact_id in DENY_ONLIES.items():
            (item,) = [entry for entry in capabilities.denying_actions(action)]
            assert item.further == further
            assert "needs s3:DeleteObject alone" in item.caveat
            assert "explicit Deny of it makes deletes of unversioned objects fail" in item.caveat
            assert fact_id in item.caveat and fact_id in item.denied.facts
            assert item.denied in capabilities.ASSUMED
            for capability in capabilities.capabilities_naming(action):
                assert item.caveat in capability.caveats, capability.id
                assert item.denied in capability.assumptions, capability.id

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
            # The reviewer's mutation: the same operation, a fact about another of its
            # further actions
            ("sts:SetSourceIdentity", "iam.sts.session-tags"),
            ("sts:TagSession", "iam.sts.set-context"),
            ("s3:GetObjectVersion", "iam.s3-object-lambda.access-points"),
        ],
    )
    def test_a_fact_about_another_further_action_of_the_operation_fails_it(
        self, monkeypatch: pytest.MonkeyPatch, further: str, fact_id: str
    ) -> None:
        """Review R, finding 4: the marker names the further actions its fact is about."""
        (item,) = [
            entry
            for entry in capabilities.FURTHER_ACTIONS
            if entry.further == further and not entry.second
        ]
        then = replace(item, fact=fact_id, caveat=f"Not asked for (fact {fact_id}).")

        assert marker_problems(then) == [f"{fact_id} is not about {further} of {item.action}"]
        changed = tuple(then if entry is item else entry for entry in capabilities.FURTHER_ACTIONS)
        monkeypatch.setattr(capabilities, "FURTHER_ACTIONS", changed)
        for problems in (capabilities.further_action_problems(), capabilities.check_catalog()):
            assert any(f"{fact_id} is not about {further}" in found for found in problems)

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
        then = replace(item, fact=fact_id, caveat=f"Not asked for (fact {fact_id}).")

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
                action,
                further,
                "omits the memory configuration",
                "iam.agentcore.harness-managed-memory",
            )
            for action, further in sorted(HARNESS_MEMORY)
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
            replace(item, fact=fact_id, caveat=f"Not asked for (fact {fact_id}).")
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
        (threat.agent_path.target, threat.agent_path.capability): threat
        for threat in report.threats
        if threat.agent_path is not None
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


# -- A delete that names no version (review R, finding 2) ---------------------------------------

DELETE = "s3:DeleteObject"
DELETE_VERSION = "s3:DeleteObjectVersion"
NO_DENY = "no-deny-of-s3-deleteobjectversion"
VERSIONED = "versioned-bucket-s3-deleteobjectversion"
DATA_OBJECTS = "arn:aws:s3:::agent-data/*"
DENY_VERSION_TO_EVERYONE: dict[str, Any] = {
    "Effect": "Deny",
    "Principal": "*",
    "Action": DELETE_VERSION,
    "Resource": DATA_OBJECTS,
}
WITHOUT_MFA = {"Bool": {"aws:MultiFactorAuthPresent": "false"}}


def with_bucket_policy(data: dict[str, Any], *statements: dict[str, Any]) -> dict[str, Any]:
    data["Resources"]["DataPolicy"] = {
        "Type": "AWS::S3::BucketPolicy",
        "Properties": {
            "Bucket": {"Ref": "Data"},
            "PolicyDocument": {"Version": "2012-10-17", "Statement": list(statements)},
        },
    }
    return data


def with_boundary(data: dict[str, Any], *statements: dict[str, Any]) -> dict[str, Any]:
    data["Resources"]["Boundary"] = {
        "Type": "AWS::IAM::ManagedPolicy",
        "Properties": {"PolicyDocument": {"Version": "2012-10-17", "Statement": list(statements)}},
    }
    data["Resources"]["Role"]["Properties"]["PermissionsBoundary"] = {"Ref": "Boundary"}
    return data


def writes(report: ThreatReport) -> dict[str, Threat]:
    """The data.write findings: the paths by target, the role-level one under "role"."""
    found: dict[str, Threat] = {}
    for threat in report.threats:
        if threat.metadata.get("capability") != "data.write":
            continue
        found[threat.agent_path.target if threat.agent_path is not None else "role"] = threat
    return found


class TestADeleteThatNamesNoVersion:
    """s3:DeleteObjectVersion is not needed by a delete that names no version, and an
    explicit Deny of it still stops one (fact iam.s3.delete-object-permissions): only
    whether such a Deny applies is asked, of the role's policies, its permissions
    boundary and the bucket policy."""

    def test_the_delete_alone_is_definite(self, engine: HybridEngine) -> None:
        found = writes(scan(engine, data_stack(allow(DELETE, S3))))

        for key in ("Data", "role"):
            assert found[key].metadata["certainty"] == "definite", key
            assert open_points(found[key]) == [], key
            assert cited(found[key]) == [DELETE], key
        (entry,) = capabilities.denying_actions(DELETE)
        assert entry.caveat in found["Data"].metadata["caveats"]

    def test_holding_the_version_action_as_well_changes_nothing(self, engine: HybridEngine) -> None:
        found = writes(scan(engine, data_stack(allow([DELETE, DELETE_VERSION], S3))))

        assert found["Data"].metadata["certainty"] == "definite"
        assert cited(found["Data"]) == [DELETE]

    def test_a_bucket_policy_that_denies_it_to_everyone_leaves_the_delete_conditional(
        self, engine: HybridEngine
    ) -> None:
        """No input shows that a bucket has never been versioned (review 14, item 14-1)."""
        data = with_bucket_policy(data_stack(allow(DELETE, S3)), DENY_VERSION_TO_EVERYONE)
        threat = writes(scan(engine, data))["Data"]

        assert threat.metadata["certainty"] == "conditional"
        assert open_points(threat) == ["DataPolicy#PolicyDocument.Statement.0", VERSIONED, NO_DENY]

    def test_the_put_still_writes_behind_that_bucket_policy(self, engine: HybridEngine) -> None:
        data = with_bucket_policy(
            data_stack(allow([DELETE, "s3:PutObject"], S3)), DENY_VERSION_TO_EVERYONE
        )
        threat = writes(scan(engine, data))["Data"]

        assert threat.metadata["certainty"] == "definite"
        assert cited(threat) == ["s3:PutObject"]

    def test_a_bucket_policy_deny_under_a_condition_is_cited(self, engine: HybridEngine) -> None:
        data = with_bucket_policy(
            data_stack(allow(DELETE, S3)), {**DENY_VERSION_TO_EVERYONE, "Condition": WITHOUT_MFA}
        )
        threat = writes(scan(engine, data))["Data"]

        assert threat.metadata["certainty"] == "conditional"
        assert open_points(threat) == ["DataPolicy#PolicyDocument.Statement.0", NO_DENY]
        assert cited(threat) == [DELETE]

    def test_a_bucket_policy_deny_is_asked_after_a_deny_in_the_role_that_may_apply(
        self, engine: HybridEngine
    ) -> None:
        data = with_bucket_policy(
            data_stack(allow(DELETE, S3), deny(DELETE_VERSION, S3, Condition=WITHOUT_MFA)),
            DENY_VERSION_TO_EVERYONE,
        )
        threat = writes(scan(engine, data))["Data"]

        # The bucket policy's Deny, which applies for certain, is the one cited
        assert threat.metadata["certainty"] == "conditional"
        assert open_points(threat) == ["DataPolicy#PolicyDocument.Statement.0", VERSIONED, NO_DENY]

    def test_a_bucket_policy_deny_of_something_else_changes_nothing(
        self, engine: HybridEngine
    ) -> None:
        other = {**DENY_VERSION_TO_EVERYONE, "Action": "s3:DeleteObjectTagging"}
        threat = writes(scan(engine, with_bucket_policy(data_stack(allow(DELETE, S3)), other)))[
            "Data"
        ]

        assert threat.metadata["certainty"] == "definite"
        assert open_points(threat) == []

    @pytest.mark.parametrize("denied", [DELETE_VERSION, "s3:Delete*Version"])
    def test_a_deny_in_the_role_leaves_the_delete_conditional(
        self, engine: HybridEngine, denied: Any
    ) -> None:
        found = writes(scan(engine, data_stack(allow(DELETE, S3), deny(denied, "*"))))

        # Any bucket may be versioned, where AWS's sentence says nothing of the Deny
        for key in ("Data", "role"):
            assert found[key].metadata["certainty"] == "conditional", key
            assert open_points(found[key]) == [
                "Role#Policies.0.PolicyDocument.Statement.1",
                VERSIONED,
                NO_DENY,
            ], key

    def test_a_deny_in_the_role_of_the_delete_itself_leaves_nothing(
        self, engine: HybridEngine
    ) -> None:
        denied = deny(["s3:GetObject", "s3:DeleteObject*"], "*")

        assert writes(scan(engine, data_stack(allow(DELETE, S3), denied))) == {}

    @pytest.mark.parametrize("status", ["Enabled", "Suspended", {"Ref": "Status"}])
    def test_a_bucket_policy_deny_on_a_bucket_that_may_be_versioned_is_cited(
        self, engine: HybridEngine, status: object
    ) -> None:
        """AWS's sentence is about unversioned objects (review of stream ACCESS-10B)."""
        data = with_bucket_policy(data_stack(allow(DELETE, S3)), DENY_VERSION_TO_EVERYONE)
        data["Resources"]["Data"]["Properties"]["VersioningConfiguration"] = {"Status": status}
        data["Parameters"] = {"Status": {"Type": "String", "Default": "Enabled"}}
        threat = writes(scan(engine, data))["Data"]

        assert threat.metadata["certainty"] == "conditional"
        assert open_points(threat) == ["DataPolicy#PolicyDocument.Statement.0", VERSIONED, NO_DENY]

    def test_a_deny_in_the_role_that_spares_the_version_action_changes_nothing(
        self, engine: HybridEngine
    ) -> None:
        spared = {"Effect": "Deny", "NotAction": "s3:DeleteObjectVersion", "Resource": "*"}
        report = scan(engine, data_stack(allow(DELETE, S3), allow("s3:GetObject", S3), spared))

        # The Deny of everything but the version action denies the delete itself
        assert "Data" not in writes(report)
        spares_delete = {"Effect": "Deny", "NotAction": "s3:Delete*", "Resource": "*"}
        found = writes(scan(engine, data_stack(allow(DELETE, S3), spares_delete)))
        assert found["Data"].metadata["certainty"] == "definite"

    def test_a_deny_in_the_role_under_a_condition_is_cited(self, engine: HybridEngine) -> None:
        data = data_stack(allow(DELETE, S3), deny(DELETE_VERSION, S3, Condition=WITHOUT_MFA))
        found = writes(scan(engine, data))

        for key in ("Data", "role"):
            assert found[key].metadata["certainty"] == "conditional", key
            assert open_points(found[key]) == [
                "Role#Policies.0.PolicyDocument.Statement.1",
                NO_DENY,
            ], key

    def test_a_deny_on_another_bucket_spares_this_one(self, engine: HybridEngine) -> None:
        data = data_stack(allow(DELETE, S3), deny(DELETE_VERSION, "arn:aws:s3:::other/*"))
        found = writes(scan(engine, data))

        assert found["Data"].metadata["certainty"] == "definite"
        # A bucket the input does not name may be that one
        assert found["role"].metadata["certainty"] == "conditional"
        assert "Role#Policies.0.PolicyDocument.Statement.1" in open_points(found["role"])

    def test_a_boundary_that_denies_it_leaves_the_delete_conditional(
        self, engine: HybridEngine
    ) -> None:
        data = with_boundary(
            data_stack(allow(DELETE, S3)), allow("s3:*", "*"), deny(DELETE_VERSION, "*")
        )
        found = writes(scan(engine, data))

        for key in ("Data", "role"):
            assert found[key].metadata["certainty"] == "conditional", key
            assert open_points(found[key]) == [
                "Role#PermissionsBoundary.Statement.1",
                VERSIONED,
                NO_DENY,
            ], key

    def test_a_boundary_that_allows_only_the_delete_takes_nothing_away(
        self, engine: HybridEngine
    ) -> None:
        """A boundary that does not allow the further action is no Deny of it."""
        data = with_boundary(data_stack(allow(DELETE, S3)), allow(DELETE, "*"))
        found = writes(scan(engine, data))

        assert found["Data"].metadata["certainty"] == "definite"
        assert open_points(found["Data"]) == []

    def test_a_boundary_deny_under_a_condition_is_cited(self, engine: HybridEngine) -> None:
        data = with_boundary(
            data_stack(allow(DELETE, S3)),
            allow("s3:*", "*"),
            deny(DELETE_VERSION, "*", Condition=WITHOUT_MFA),
        )
        threat = writes(scan(engine, data))["Data"]

        assert threat.metadata["certainty"] == "conditional"
        assert open_points(threat) == ["Role#PermissionsBoundary.Statement.1", NO_DENY]


PLAN_ENTRY = "aws_bedrockagentcore_agent_runtime.analyst"
PLAN_ARCHIVE = "aws_s3_bucket.archive"
PLAN_REPORTS = "aws_s3_bucket.reports"


def plan_writes(engine: HybridEngine, *bucket_statements: dict[str, Any]) -> dict[str, Threat]:
    """The data.write paths of the analyst of ``resource_policy_deny``, as a plan, once its
    role may delete any object and the archive bucket's policy holds ``bucket_statements``."""
    edits: dict[str, dict[str, Any]] = {
        "aws_iam_role_policy.analyst": {
            "policy": json.dumps({"Version": "2012-10-17", "Statement": [allow(DELETE, "*")]})
        },
        "aws_s3_bucket_policy.archive": {
            "policy": json.dumps({"Version": "2012-10-17", "Statement": list(bucket_statements)})
        },
    }
    report = scan_plan(engine, edited_plan(edits))
    return {
        threat.agent_path.target: threat
        for threat in report.threats
        if threat.agent_path is not None
        and threat.agent_path.entry == PLAN_ENTRY
        and threat.metadata.get("capability") == "data.write"
    }


class TestADeleteThatNamesNoVersionInAPlan:
    ARCHIVE_OBJECTS = "arn:aws:s3:::agentcore-fixture-archive/*"

    def test_a_bucket_policy_that_denies_it_to_everyone_is_cited(
        self, engine: HybridEngine
    ) -> None:
        """As in a template: no input shows that a bucket has never been versioned."""
        denied = {**DENY_VERSION_TO_EVERYONE, "Resource": self.ARCHIVE_OBJECTS}
        found = plan_writes(engine, denied)

        points = open_points(found[PLAN_ARCHIVE])
        assert found[PLAN_ARCHIVE].metadata["certainty"] == "conditional"
        assert "aws_s3_bucket_policy.archive#policy.Statement.0" in points
        assert VERSIONED in points and NO_DENY in points
        assert NO_DENY not in open_points(found[PLAN_REPORTS])

    def test_a_bucket_policy_deny_under_a_condition_is_cited(self, engine: HybridEngine) -> None:
        denied = {
            **DENY_VERSION_TO_EVERYONE,
            "Resource": self.ARCHIVE_OBJECTS,
            "Condition": WITHOUT_MFA,
        }
        threat = plan_writes(engine, denied)[PLAN_ARCHIVE]

        assert threat.metadata["certainty"] == "conditional"
        points = open_points(threat)
        assert "aws_s3_bucket_policy.archive#policy.Statement.0" in points
        assert NO_DENY in points

    def test_a_bucket_policy_that_allows_changes_nothing_of_the_delete(
        self, engine: HybridEngine
    ) -> None:
        allowed = {**DENY_VERSION_TO_EVERYONE, "Effect": "Allow", "Resource": self.ARCHIVE_OBJECTS}
        threat = plan_writes(engine, allowed)[PLAN_ARCHIVE]

        assert NO_DENY not in open_points(threat)


# -- Every second permission is asked, beside the target as on it (stream ACCESS-9) ------------

INTERPRETER = [
    AC + "CreateCodeInterpreter",
    AC + "StartCodeInterpreterSession",
    AC + "InvokeCodeInterpreter",
    "iam:PassRole",
]


def open_points_of(threat: Threat) -> list[str]:
    return [entry["subject"] for entry in threat.metadata.get("assumptions", [])]


def creating(*actions: str) -> Threat:
    """The role-level finding of iam.pass_role_create for a role that holds ``actions``."""
    report = scan(
        HybridEngine(), template(Role=role(allow(list(actions), "*")), Agent=runtime("Role"))
    )
    (found,) = [
        threat
        for threat in report.threats
        if threat.agent_path is None and threat.metadata.get("capability") == "iam.pass_role_create"
    ]
    return found


def _counted(item: capabilities.Capability) -> list[tuple[int, str]]:
    """Each action a capability counts, with the index of the requirement it is in."""
    return [
        (index, action)
        for index, requirement in enumerate(item.needs)
        for action in requirement.any_of
    ]


def _ways_with_a_second_permission() -> list[Any]:
    """Each member of the catalog that counts an action with a second permission, once per
    such action and second permission."""
    found = []
    for item in capabilities.CAPABILITIES:
        for index, action in _counted(item):
            for further in capabilities.second_permissions(action):
                found.append(
                    pytest.param(
                        item, index, action, further, id=f"{item.id}:{action}+{further.further}"
                    )
                )
    return found


def one_way(monkeypatch: pytest.MonkeyPatch, member: capabilities.Capability) -> None:
    """The engine's catalog with the family of ``member`` done in that one way only, so
    that a way that needs more than another of its family is what the finding shows."""
    real = access_catalog.adapted()
    entries = [
        access_catalog._capability(member.family_id, [member])
        if entry.id == member.family_id
        else entry
        for entry in real.capabilities()
    ]
    monkeypatch.setattr(access_catalog, "adapted", lambda: access_catalog.RealCatalog(entries))


def holding(item: capabilities.Capability, index: int, action: str, *more: str) -> list[str]:
    """One action of each requirement of ``item`` (``action`` for requirement ``index``),
    and ``more``."""
    chosen = [
        action if at == index else requirement.any_of[0]
        for at, requirement in enumerate(item.needs)
    ]
    return list(dict.fromkeys((*chosen, *more)))


class TestEverySecondPermissionIsAsked:
    def test_no_second_permission_of_an_action_asked_beside_the_target_is_left_out(
        self,
    ) -> None:
        """A create is asked beside the target (``On.NEW_RESOURCE``); its second
        permissions are folded in ``RoleReaches._way`` as those of an action asked on the
        target are. Each is checked end to end below."""
        beside = {
            (item.action, item.further)
            for item in capabilities.FURTHER_ACTIONS
            if item.second
            and any(
                requirement.on is not capabilities.On.TARGET and item.action in requirement.any_of
                for entry in capabilities.CAPABILITIES
                for requirement in entry.needs
            )
        }
        assert beside == {
            (AC + "CreateAgentRuntime", AC + "PassCapacityProvider"),
            *HARNESS_MEMORY,
            *((AC + created, AC + "TagResource") for created in CREATES),
        }
        assert {
            (str(param.values[2]), param.values[3].further)
            for param in _ways_with_a_second_permission()
        } >= beside

    @pytest.mark.parametrize(
        ("item", "index", "action", "further"), _ways_with_a_second_permission()
    )
    def test_a_role_without_it_holds_conditionally_and_with_it_for_certain(
        self,
        monkeypatch: pytest.MonkeyPatch,
        item: capabilities.Capability,
        index: int,
        action: str,
        further: capabilities.FurtherAction,
    ) -> None:
        """Through the real engine: the role holds, on ``*``, one action of each
        requirement of the way and, where the way passes a role, iam:PassRole. Without the
        second permission the role-level finding is conditional and names its open point;
        with it on ``*`` as well, that open point is gone."""
        one_way(monkeypatch, item)
        point = further.without.id
        engine = HybridEngine()

        def finding(*actions: str) -> Threat:
            data = template(Role=role(allow(list(actions), "*")), Agent=runtime("Role"))
            return role_findings(scan(engine, data))[item.family_id]

        others = [
            entry.further
            for entry in capabilities.second_permissions(action)
            if entry.further != further.further
        ]
        without = finding(*holding(item, index, action, "iam:PassRole", *others))
        assert without.metadata["certainty"] == "conditional"
        assert point in open_points_of(without)

        held = finding(*holding(item, index, action, "iam:PassRole", *others, further.further))
        assert point not in open_points_of(held)

    def test_a_code_interpreter_create_without_tag_resource_is_conditional(self) -> None:
        threat = creating(*INTERPRETER)

        assert threat.metadata["certainty"] == "conditional"
        assert open_points_of(threat) == ["call-without-bedrock-agentcore-tagresource"]

    def test_a_code_interpreter_create_with_tag_resource_is_definite(self) -> None:
        threat = creating(*INTERPRETER, AC + "TagResource")

        assert threat.metadata["certainty"] == "definite"
        assert open_points_of(threat) == []

    def test_the_tag_resource_statement_is_cited_beside_the_create(self) -> None:
        report = scan(
            HybridEngine(),
            template(
                Role=role(allow(INTERPRETER, "*"), allow(AC + "TagResource", "*")),
                Agent=runtime("Role"),
            ),
        )
        (threat,) = [
            t
            for t in report.threats
            if t.agent_path is None and t.metadata.get("capability") == "iam.pass_role_create"
        ]
        assert AC + "TagResource" in cited(threat)

    def test_a_harness_create_without_create_memory_is_conditional(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The harness way needs all the runtime way needs and more, so in the family the
        runtime way is what a finding shows; done in the harness way alone, CreateMemory
        is asked."""
        (harness,) = [
            item for item in capabilities.CAPABILITIES if item.id == "iam.pass_role_create.harness"
        ]
        one_way(monkeypatch, harness)
        threat = creating(
            AC + "CreateHarness",
            AC + "CreateAgentRuntime",
            AC + "CreateAgentRuntimeEndpoint",
            AC + "CreateWorkloadIdentity",
            AC + "GetAgentRuntime",
            AC + "InvokeAgentRuntimeCommand",
            AC + "TagResource",
            AC + "GetMemory",
            AC + "PassCapacityProvider",
            "iam:PassRole",
        )

        assert threat.metadata["certainty"] == "conditional"
        assert open_points_of(threat) == ["call-without-bedrock-agentcore-creatememory"]

    def test_of_the_ways_of_a_family_the_surest_counts(self) -> None:
        """A role that holds the code interpreter's actions with TagResource, and the
        runtime's without PassCapacityProvider: the finding is the interpreter's way,
        definite, and not the runtime's, conditional."""
        threat = creating(
            *INTERPRETER,
            AC + "TagResource",
            AC + "CreateAgentRuntime",
            AC + "CreateAgentRuntimeEndpoint",
            AC + "CreateWorkloadIdentity",
            AC + "InvokeAgentRuntimeCommand",
        )

        assert threat.metadata["certainty"] == "definite"

    def test_of_the_actions_of_a_requirement_one_that_needs_nothing_beside_is_preferred(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``RoleReaches._way`` ranks the actions of a requirement by certainty, then one
        that needs nothing beside it. No action of a requirement asked beside the target
        has a second permission today, so one is given to InvokeAgentRuntimeCommand: of
        it and InvokeAgentRuntimeCommandShell, both held for certain, the shell is cited."""
        command = AC + "InvokeAgentRuntimeCommand"
        given = capabilities.FurtherAction(
            command,
            AC + "TagResource",
            capabilities.AskedOn.ITS_OWN_TYPE,
            AC + "runtime",
        )
        patched = dict(capabilities._FURTHER_OF)
        patched[command.lower()] = (given,)
        monkeypatch.setattr(capabilities, "_FURTHER_OF", patched)
        (runtime_way,) = [
            item for item in capabilities.CAPABILITIES if item.id == "iam.pass_role_create.runtime"
        ]
        one_way(monkeypatch, runtime_way)

        threat = creating(
            AC + "CreateAgentRuntime",
            AC + "CreateAgentRuntimeEndpoint",
            AC + "CreateWorkloadIdentity",
            command,
            command + "Shell",
            AC + "TagResource",
            AC + "PassCapacityProvider",
            "iam:PassRole",
        )

        assert threat.metadata["certainty"] == "definite"
        assert command + "Shell" in cited(threat)
        assert command not in cited(threat)

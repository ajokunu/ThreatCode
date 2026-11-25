"""A bucket is shown to have never been versioned only where nothing implies it is.

A Deny of ``s3:DeleteObjectVersion`` that applies for certain takes a delete away only
on a bucket the input shows to be unversioned (fact iam.s3.delete-object-permissions,
``access_reach._shows_unversioned``). Review S of ACCESS-10B found a CloudFormation
bucket with ``ObjectLockEnabled: true`` and no ``VersioningConfiguration`` read as
unversioned, although Object Lock works only in a versioned bucket (fact
aws.s3.object-lock-needs-versioning): the delete path to it was reported as gone
where it may exist (stream ACCESS-11, item 11-1). Object Lock in every form the two
dialects state it, a replication rule anywhere in the input, and a separate Terraform
resource that may version a bucket now each keep the bucket from being shown
unversioned. Item 11-4: the separate ``aws_s3_bucket_versioning`` resource had no
test of its own.

Each case comes with a control that differs only in the property under test and in
which the delete is gone, so that no case passes for another reason.
"""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import allow, deny, scan
from tests.test_agentcore.test_access_further_actions import (
    DELETE,
    DELETE_VERSION,
    DENY_VERSION_TO_EVERYONE,
    NO_DENY,
    S3,
    VERSIONED,
    data_stack,
    open_points,
    with_bucket_policy,
    writes,
)
from tests.test_agentcore.test_access_policy_engine import scan_plan
from tests.test_agentcore.test_access_policy_spellings import _plan as edited_plan
from threatcode.agentcore import access_reach, facts
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.threat import Threat

BUCKET_POLICY = "DataPolicy#PolicyDocument.Statement.0"
ROLE_DENY = "Role#Policies.0.PolicyDocument.Statement.1"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def assert_kept(threat: Threat | None, *points: str) -> None:
    """The delete path is there, conditional, resting on ``points`` and the two open points."""
    assert threat is not None, "the delete path is gone"
    assert threat.metadata["certainty"] == "conditional"
    assert open_points(threat) == [*points, VERSIONED, NO_DENY]


# -- In a template ------------------------------------------------------------------------------


def bucket_policy_deny(**properties: Any) -> dict[str, Any]:
    """The reviewer's input: a bucket policy that denies s3:DeleteObjectVersion to
    everyone, on the bucket ``Data`` with ``properties`` beside its name."""
    data = with_bucket_policy(data_stack(allow(DELETE, S3)), DENY_VERSION_TO_EVERYONE)
    data["Resources"]["Data"]["Properties"].update(properties)
    return data


def identity_deny(**properties: Any) -> dict[str, Any]:
    """The same with the Deny in the role's own policy."""
    data = data_stack(allow(DELETE, S3), deny(DELETE_VERSION, "*"))
    data["Resources"]["Data"]["Properties"].update(properties)
    return data


OBJECT_LOCK_IN_A_TEMPLATE = [
    pytest.param({"ObjectLockEnabled": True}, id="ObjectLockEnabled true"),
    pytest.param({"ObjectLockEnabled": "true"}, id="ObjectLockEnabled as text"),
    pytest.param({"ObjectLockEnabled": {"Ref": "Lock"}}, id="ObjectLockEnabled a parameter"),
    pytest.param(
        {"ObjectLockEnabled": {"Fn::If": ["Locked", True, False]}}, id="ObjectLockEnabled Fn::If"
    ),
    pytest.param(
        {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}},
        id="ObjectLockConfiguration",
    ),
    pytest.param(
        {
            "ObjectLockEnabled": True,
            "ObjectLockConfiguration": {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}},
            },
        },
        id="both, with a rule",
    ),
]

REPLICATION: dict[str, Any] = {
    "ReplicationConfiguration": {
        "Role": "arn:aws:iam::123456789012:role/replication",
        "Rules": [
            {
                "Status": "Enabled",
                "Destination": {"Bucket": "arn:aws:s3:::agent-data-copy"},
            }
        ],
    }
}


def with_parameters(data: dict[str, Any]) -> dict[str, Any]:
    data["Parameters"] = {"Lock": {"Type": "String", "Default": "true"}}
    data["Conditions"] = {"Locked": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    return data


class TestObjectLockInATemplate:
    @pytest.mark.parametrize("properties", OBJECT_LOCK_IN_A_TEMPLATE)
    def test_a_bucket_policy_deny_leaves_the_delete_conditional(
        self, engine: HybridEngine, properties: dict[str, Any]
    ) -> None:
        data = with_parameters(bucket_policy_deny(**properties))

        assert_kept(writes(scan(engine, data)).get("Data"), BUCKET_POLICY)

    @pytest.mark.parametrize("properties", OBJECT_LOCK_IN_A_TEMPLATE)
    def test_a_deny_in_the_role_leaves_the_delete_conditional(
        self, engine: HybridEngine, properties: dict[str, Any]
    ) -> None:
        data = with_parameters(identity_deny(**properties))

        assert_kept(writes(scan(engine, data)).get("Data"), ROLE_DENY)

    @pytest.mark.parametrize(
        "properties",
        [
            pytest.param({}, id="neither"),
            pytest.param({"ObjectLockEnabled": False}, id="ObjectLockEnabled false"),
            pytest.param({"ObjectLockEnabled": "false"}, id="ObjectLockEnabled false as text"),
        ],
    )
    def test_without_object_lock_the_certain_case_still_holds(
        self, engine: HybridEngine, properties: dict[str, Any]
    ) -> None:
        for data in (bucket_policy_deny(**properties), identity_deny(**properties)):
            assert "Data" not in writes(scan(engine, data))


class TestReplicationInATemplate:
    """No page read for the project says whether a replication rule needs a versioned
    source or destination bucket: a rule anywhere in the input keeps every bucket from
    being shown unversioned."""

    def test_a_replication_rule_on_the_bucket_leaves_the_delete_conditional(
        self, engine: HybridEngine
    ) -> None:
        assert_kept(
            writes(scan(engine, bucket_policy_deny(**copy.deepcopy(REPLICATION)))).get("Data"),
            BUCKET_POLICY,
        )

    def test_a_replication_rule_on_another_bucket_leaves_the_delete_conditional(
        self, engine: HybridEngine
    ) -> None:
        data = bucket_policy_deny()
        data["Resources"]["Source"] = {
            "Type": "AWS::S3::Bucket",
            "Properties": {"BucketName": "agent-source", **copy.deepcopy(REPLICATION)},
        }
        data["Resources"]["Source"]["Properties"]["ReplicationConfiguration"]["Rules"][0][
            "Destination"
        ]["Bucket"] = "arn:aws:s3:::agent-data"

        assert_kept(writes(scan(engine, data)).get("Data"), BUCKET_POLICY)

    def test_the_other_bucket_alone_changes_nothing(self, engine: HybridEngine) -> None:
        data = bucket_policy_deny()
        data["Resources"]["Source"] = {
            "Type": "AWS::S3::Bucket",
            "Properties": {"BucketName": "agent-source"},
        }

        assert "Data" not in writes(scan(engine, data))


class TestTheFact:
    def test_the_sentence_is_recorded_with_its_quote(self) -> None:
        item = facts.fact("aws.s3.object-lock-needs-versioning")

        assert item.verified
        assert (
            item.source == "https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html"
        )
        assert "Object Lock works only in buckets that have S3 Versioning enabled." in (
            item.evidence or ""
        )


# -- In a plan ----------------------------------------------------------------------------------

ARCHIVE = "aws_s3_bucket.archive"
REPORTS = "aws_s3_bucket.reports"
ANALYST = "aws_bedrockagentcore_agent_runtime.analyst"
ARCHIVE_OBJECTS = "arn:aws:s3:::agentcore-fixture-archive/*"
PLAN_BUCKET_POLICY = "aws_s3_bucket_policy.archive#policy.Statement.0"
# Where a bucket of a plan states its versioning or what may imply it
BUCKET_KEYS = ("versioning", "object_lock_enabled", "object_lock_configuration")
REPLICATION_KEY = "replication_configuration"
UNKNOWN = object()


def _set_bucket(data: dict[str, Any], address: str, values: dict[str, Any]) -> None:
    """Make each key of ``BUCKET_KEYS`` and the replication key absent from the bucket at
    ``address``, then set ``values``: a value known at plan time, or ``UNKNOWN``."""
    for change in data["resource_changes"]:
        if change["address"] != address:
            continue
        after, unknown = change["change"]["after"], change["change"]["after_unknown"]
        for key in (*BUCKET_KEYS, REPLICATION_KEY):
            after.pop(key, None)
            unknown.pop(key, None)
        for key, value in values.items():
            if value is UNKNOWN:
                unknown[key] = True
            else:
                after[key] = value
    for resource in data["planned_values"]["root_module"]["resources"]:
        if resource["address"] != address:
            continue
        for key in (*BUCKET_KEYS, REPLICATION_KEY):
            resource["values"].pop(key, None)
        resource["values"].update(
            {key: value for key, value in values.items() if value is not UNKNOWN}
        )


def _add_resource(
    data: dict[str, Any], kind: str, name: str, after: dict[str, Any], unknown: dict[str, Any]
) -> None:
    """A resource the plan creates, with ``after`` known and ``unknown`` decided at apply."""
    address = f"{kind}.{name}"
    common = {
        "address": address,
        "mode": "managed",
        "type": kind,
        "name": name,
        "provider_name": "registry.terraform.io/hashicorp/aws",
    }
    data["resource_changes"].append(
        {
            **common,
            "change": {
                "actions": ["create"],
                "before": None,
                "after": after,
                "after_unknown": unknown,
                "before_sensitive": False,
                "after_sensitive": {},
            },
        }
    )
    data["planned_values"]["root_module"]["resources"].append(
        {**common, "schema_version": 0, "values": after, "sensitive_values": {}}
    )


PLAN_ROLE_DENY = "aws_iam_role_policy.analyst#policy.Statement.1"
ROLE = "aws_iam_role.analyst"


def plan(
    archive: dict[str, Any] | None = None,
    reports: dict[str, Any] | None = None,
    *,
    in_the_role: bool = False,
) -> dict[str, Any]:
    """The plan of ``resource_policy_deny`` with the analyst's role allowed to delete any
    object and s3:DeleteObjectVersion denied on the archive: to everyone by the bucket
    policy, or by the role's own policy. Both buckets state nothing that implies
    versioning, but for ``archive`` and ``reports``.

    Which policies a role of a plan holds is known only once its ARN, its inline and
    managed policies and the role its policy is attached to are; for the role's Deny
    they are made known, so that the Deny applies for certain.
    """
    denied = {**DENY_VERSION_TO_EVERYONE, "Resource": ARCHIVE_OBJECTS}
    statements = [allow(DELETE, "*")]
    edits: dict[str, dict[str, Any]] = {
        "aws_s3_bucket_policy.archive": {
            "policy": json.dumps({"Version": "2012-10-17", "Statement": [denied]})
        },
    }
    if in_the_role:
        statements.append(deny(DELETE_VERSION, "*"))
        edits["aws_s3_bucket_policy.archive"] = {
            "policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [{**denied, "Action": "s3:GetBucketTagging"}],
                }
            )
        }
        edits["aws_iam_role_policy.analyst"] = {"role": "analyst-agent"}
        edits[ROLE] = {
            "arn": "arn:aws:iam::123456789012:role/analyst-agent",
            "inline_policy": [],
            "managed_policy_arns": [],
        }
    edits.setdefault("aws_iam_role_policy.analyst", {})["policy"] = json.dumps(
        {"Version": "2012-10-17", "Statement": statements}
    )
    data = edited_plan(edits)
    _set_bucket(data, ARCHIVE, archive or {})
    _set_bucket(data, REPORTS, reports or {})
    return data


IN_THE_ROLE = pytest.mark.parametrize("in_the_role", [False, True], ids=["bucket policy", "role"])


def denied_by(in_the_role: bool) -> str:
    return PLAN_ROLE_DENY if in_the_role else PLAN_BUCKET_POLICY


def archive_delete(engine: HybridEngine, data: dict[str, Any]) -> Threat | None:
    report = scan_plan(engine, data)
    for threat in report.threats:
        if (
            threat.path is not None
            and threat.path.entry == ANALYST
            and threat.path.target == ARCHIVE
            and threat.metadata.get("capability") == "data.write"
        ):
            return threat
    return None


def assert_kept_in_plan(threat: Threat | None, point: str) -> None:
    assert threat is not None, "the delete path is gone"
    assert threat.metadata["certainty"] == "conditional"
    points = open_points(threat)
    assert point in points and VERSIONED in points and NO_DENY in points, points


class TestTheControlInAPlan:
    """With nothing that implies versioning, the delete is gone, as in a template: the
    plan cases below differ from this one only in the property under test."""

    @IN_THE_ROLE
    def test_the_delete_is_gone(self, engine: HybridEngine, in_the_role: bool) -> None:
        assert archive_delete(engine, plan(in_the_role=in_the_role)) is None

    @pytest.mark.parametrize(
        "archive",
        [
            pytest.param({"object_lock_enabled": False}, id="object_lock_enabled false"),
            pytest.param({"object_lock_configuration": []}, id="no object_lock_configuration"),
            pytest.param({"replication_configuration": []}, id="no replication_configuration"),
        ],
    )
    def test_a_property_that_says_no_changes_nothing(
        self, engine: HybridEngine, archive: dict[str, Any]
    ) -> None:
        assert archive_delete(engine, plan(archive)) is None


OBJECT_LOCK_IN_A_PLAN = [
    pytest.param({"object_lock_enabled": True}, id="object_lock_enabled true"),
    pytest.param({"object_lock_enabled": UNKNOWN}, id="object_lock_enabled unknown"),
    pytest.param(
        {"object_lock_configuration": [{"object_lock_enabled": "Enabled", "rule": []}]},
        id="an object_lock_configuration block",
    ),
    pytest.param({"object_lock_configuration": UNKNOWN}, id="object_lock_configuration unknown"),
]


class TestObjectLockInAPlan:
    @pytest.mark.parametrize("archive", OBJECT_LOCK_IN_A_PLAN)
    @IN_THE_ROLE
    def test_the_delete_is_conditional(
        self, engine: HybridEngine, archive: dict[str, Any], in_the_role: bool
    ) -> None:
        data = plan(archive, in_the_role=in_the_role)

        assert_kept_in_plan(archive_delete(engine, data), denied_by(in_the_role))

    def test_a_separate_object_lock_configuration_leaves_it_conditional(
        self, engine: HybridEngine
    ) -> None:
        data = plan()
        _add_resource(
            data,
            "aws_s3_bucket_object_lock_configuration",
            "archive",
            {"object_lock_enabled": "Enabled", "rule": []},
            {"bucket": True, "id": True},
        )

        assert_kept_in_plan(archive_delete(engine, data), PLAN_BUCKET_POLICY)


class TestReplicationInAPlan:
    @pytest.mark.parametrize(
        ("archive", "reports"),
        [
            pytest.param({REPLICATION_KEY: UNKNOWN}, None, id="unknown on the bucket"),
            pytest.param(
                {REPLICATION_KEY: [{"role": "arn:aws:iam::123456789012:role/r", "rules": []}]},
                None,
                id="a block on the bucket",
            ),
            pytest.param(None, {REPLICATION_KEY: UNKNOWN}, id="unknown on another bucket"),
        ],
    )
    def test_a_replication_rule_leaves_it_conditional(
        self, engine: HybridEngine, archive: dict[str, Any] | None, reports: dict[str, Any] | None
    ) -> None:
        assert_kept_in_plan(archive_delete(engine, plan(archive, reports)), PLAN_BUCKET_POLICY)

    def test_a_separate_replication_configuration_leaves_it_conditional(
        self, engine: HybridEngine
    ) -> None:
        data = plan()
        _add_resource(
            data,
            "aws_s3_bucket_replication_configuration",
            "reports",
            {"role": "arn:aws:iam::123456789012:role/r", "rule": []},
            {"bucket": True, "id": True},
        )

        assert_kept_in_plan(archive_delete(engine, data), PLAN_BUCKET_POLICY)


# -- The separate versioning resource (item 11-4) ----------------------------------------------


def with_versioning_resource(data: dict[str, Any], status: object) -> dict[str, Any]:
    """An ``aws_s3_bucket_versioning`` whose status is ``status``, or decided at apply."""
    configuration: dict[str, Any] = {"mfa_delete": None}
    unknown: dict[str, Any] = {"bucket": True, "id": True, "versioning_configuration": [{}]}
    if status is UNKNOWN:
        unknown["versioning_configuration"] = [{"status": True}]
    else:
        configuration["status"] = status
    _add_resource(
        data,
        "aws_s3_bucket_versioning",
        "archive",
        {"versioning_configuration": [configuration], "expected_bucket_owner": None},
        unknown,
    )
    return data


VERSIONING_STATUSES = [
    pytest.param("Enabled", id="enabled"),
    pytest.param("Suspended", id="suspended"),
    pytest.param(UNKNOWN, id="unknown at plan time"),
]


class TestTheSeparateVersioningResource:
    @pytest.mark.parametrize("status", VERSIONING_STATUSES)
    @IN_THE_ROLE
    def test_the_delete_is_conditional(
        self, engine: HybridEngine, status: object, in_the_role: bool
    ) -> None:
        data = with_versioning_resource(plan(in_the_role=in_the_role), status)

        assert_kept_in_plan(archive_delete(engine, data), denied_by(in_the_role))

    def test_ignoring_the_resource_would_take_the_delete_away(
        self, engine: HybridEngine, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The mutation of review S (M13): the tests above fail under it."""
        monkeypatch.setattr(
            access_reach,
            "_BUCKET_VERSIONED_BY_TYPES",
            access_reach._BUCKET_VERSIONED_BY_TYPES - {"aws_s3_bucket_versioning"},
        )
        data = with_versioning_resource(plan(), "Enabled")

        assert archive_delete(engine, data) is None

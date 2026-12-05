"""No input shows that a bucket has never been versioned (review 14, item 14-1).

``s3:DeleteObjectVersion`` is a further action that a delete naming no version does not
need, and an explicit Deny of it makes deletes of unversioned objects fail (fact
iam.s3.delete-object-permissions). Until review 14 a Deny that applied for certain
took the delete path away where the input "showed the bucket as unversioned": no
versioning property, no Object Lock, no replication rule and none of three separate
Terraform resources. But a template states what is to be deployed, not the bucket's
history: a bucket that an earlier version of the stack versioned stays versioned when
the property is removed, and versioning can be switched on outside the template. On
such a bucket the delete still works, and the scan said there was no delete path.

Now such a Deny makes the delete conditional in every case, citing the Deny and the open
point ``versioned-bucket-s3-deleteobjectversion``, and never takes the path away. Each
case below is a bucket that states nothing about its versioning, the case the removed
code read as unversioned; the Deny sits in the bucket policy, in the role's own policy
or in its permissions boundary, in a template and in a plan.
"""

from __future__ import annotations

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
    cited,
    data_stack,
    open_points,
    with_boundary,
    with_bucket_policy,
    writes,
)
from tests.test_agentcore.test_access_policy_engine import scan_plan
from tests.test_agentcore.test_access_policy_spellings import _plan as edited_plan
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.threat import Threat

PUT = "s3:PutObject"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def assert_conditional(threat: Threat | None, denied_by: str) -> None:
    """The delete path is there, conditional, citing the Deny and the two open points."""
    assert threat is not None, "the delete path is gone"
    assert threat.metadata["certainty"] == "conditional"
    points = open_points(threat)
    assert denied_by in points, points
    assert VERSIONED in points and NO_DENY in points, points
    assert cited(threat) == [DELETE]


# -- In a template ------------------------------------------------------------------------------


def in_the_bucket_policy(*actions: str) -> dict[str, Any]:
    return with_bucket_policy(data_stack(allow(list(actions), S3)), DENY_VERSION_TO_EVERYONE)


def in_the_role(*actions: str) -> dict[str, Any]:
    return data_stack(allow(list(actions), S3), deny(DELETE_VERSION, "*"))


def in_the_boundary(*actions: str) -> dict[str, Any]:
    return with_boundary(
        data_stack(allow(list(actions), S3)), allow("s3:*", "*"), deny(DELETE_VERSION, "*")
    )


TEMPLATE_DENIES = [
    pytest.param(in_the_bucket_policy, "DataPolicy#PolicyDocument.Statement.0", id="bucket policy"),
    pytest.param(in_the_role, "Role#Policies.0.PolicyDocument.Statement.1", id="role"),
    pytest.param(in_the_boundary, "Role#PermissionsBoundary.Statement.1", id="boundary"),
]


class TestInATemplate:
    @pytest.mark.parametrize(("stack", "denied_by"), TEMPLATE_DENIES)
    def test_a_certain_deny_leaves_the_delete_conditional(
        self, engine: HybridEngine, stack: Any, denied_by: str
    ) -> None:
        data = stack(DELETE)
        assert "VersioningConfiguration" not in data["Resources"]["Data"]["Properties"]

        assert_conditional(writes(scan(engine, data)).get("Data"), denied_by)

    @pytest.mark.parametrize(("stack", "denied_by"), TEMPLATE_DENIES[1:])
    def test_the_role_level_finding_is_conditional_as_well(
        self, engine: HybridEngine, stack: Any, denied_by: str
    ) -> None:
        assert_conditional(writes(scan(engine, stack(DELETE))).get("role"), denied_by)

    def test_without_a_deny_the_delete_is_definite(self, engine: HybridEngine) -> None:
        threat = writes(scan(engine, data_stack(allow(DELETE, S3))))["Data"]

        assert threat.metadata["certainty"] == "definite"
        assert open_points(threat) == []
        assert cited(threat) == [DELETE]

    @pytest.mark.parametrize(("stack", "denied_by"), TEMPLATE_DENIES)
    def test_a_role_that_may_also_put_keeps_its_definite_write(
        self, engine: HybridEngine, stack: Any, denied_by: str
    ) -> None:
        threat = writes(scan(engine, stack(DELETE, PUT)))["Data"]

        assert threat.metadata["certainty"] == "definite"
        assert cited(threat) == [PUT]
        assert denied_by not in open_points(threat)


# -- In a plan ----------------------------------------------------------------------------------

ARCHIVE = "aws_s3_bucket.archive"
REPORTS = "aws_s3_bucket.reports"
ANALYST = "aws_bedrockagentcore_agent_runtime.analyst"
ROLE = "aws_iam_role.analyst"
ROLE_POLICY = "aws_iam_role_policy.analyst"
BUCKET_POLICY = "aws_s3_bucket_policy.archive"
ARCHIVE_OBJECTS = "arn:aws:s3:::agentcore-fixture-archive/*"
BOUNDARY_ARN = "arn:aws:iam::123456789012:policy/analyst-boundary"
# Where a bucket of a plan states its versioning or what may imply it
BUCKET_KEYS = ("versioning", "object_lock_enabled", "object_lock_configuration")
REPLICATION_KEY = "replication_configuration"


def _states_nothing(data: dict[str, Any], address: str) -> None:
    """Make every key of ``BUCKET_KEYS`` and the replication key absent from the bucket at
    ``address``: neither known nor decided at apply."""
    for change in data["resource_changes"]:
        if change["address"] == address:
            for key in (*BUCKET_KEYS, REPLICATION_KEY):
                change["change"]["after"].pop(key, None)
                change["change"]["after_unknown"].pop(key, None)
    for resource in data["planned_values"]["root_module"]["resources"]:
        if resource["address"] == address:
            for key in (*BUCKET_KEYS, REPLICATION_KEY):
                resource["values"].pop(key, None)


def _add_policy(data: dict[str, Any], name: str, arn: str, statements: list[Any]) -> None:
    """An ``aws_iam_policy`` the plan creates, with its ARN and document known."""
    address = f"aws_iam_policy.{name}"
    common = {
        "address": address,
        "mode": "managed",
        "type": "aws_iam_policy",
        "name": name,
        "provider_name": "registry.terraform.io/hashicorp/aws",
    }
    after = {
        "name": name,
        "path": "/",
        "description": None,
        "arn": arn,
        "policy": json.dumps({"Version": "2012-10-17", "Statement": statements}),
        "tags": None,
    }
    unknown = {"id": True, "policy_id": True, "tags_all": True, "attachment_count": True}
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


def plan(where: str | None, *actions: str) -> dict[str, Any]:
    """The plan of ``resource_policy_deny`` with the analyst's role allowed ``actions`` on
    any object and s3:DeleteObjectVersion denied ``where``: in the archive's bucket policy,
    in the role's own policy or in its permissions boundary, or nowhere (None). Neither
    bucket states anything about its versioning.

    Which policies a role of a plan holds is known only once its ARN, its inline and
    managed policies and the role its policy is attached to are; they are made known, so
    that a Deny in the role or its boundary applies for certain.
    """
    harmless = {**DENY_VERSION_TO_EVERYONE, "Action": "s3:GetBucketTagging"}
    bucket = {**DENY_VERSION_TO_EVERYONE, "Resource": ARCHIVE_OBJECTS}
    statements = [allow(list(actions), "*")]
    if where == "role":
        statements.append(deny(DELETE_VERSION, "*"))
    role: dict[str, Any] = {
        "arn": "arn:aws:iam::123456789012:role/analyst-agent",
        "inline_policy": [],
        "managed_policy_arns": [],
    }
    if where == "boundary":
        role["permissions_boundary"] = BOUNDARY_ARN
    data = edited_plan(
        {
            BUCKET_POLICY: {
                "policy": json.dumps(
                    {
                        "Version": "2012-10-17",
                        "Statement": [bucket if where == "bucket policy" else harmless],
                    }
                )
            },
            ROLE_POLICY: {
                "role": "analyst-agent",
                "policy": json.dumps({"Version": "2012-10-17", "Statement": statements}),
            },
            ROLE: role,
        }
    )
    if where == "boundary":
        _add_policy(
            data,
            "boundary",
            BOUNDARY_ARN,
            [allow("s3:*", "*"), deny(DELETE_VERSION, "*")],
        )
    _states_nothing(data, ARCHIVE)
    _states_nothing(data, REPORTS)
    return data


def archive_write(engine: HybridEngine, data: dict[str, Any]) -> Threat | None:
    for threat in scan_plan(engine, data).threats:
        if (
            threat.agent_path is not None
            and threat.agent_path.entry == ANALYST
            and threat.agent_path.target == ARCHIVE
            and threat.metadata.get("capability") == "data.write"
        ):
            return threat
    return None


PLAN_DENIES = [
    pytest.param("bucket policy", f"{BUCKET_POLICY}#policy.Statement.0", id="bucket policy"),
    pytest.param("role", f"{ROLE_POLICY}#policy.Statement.1", id="role"),
    pytest.param("boundary", f"{ROLE}#permissions_boundary.Statement.1", id="boundary"),
]


class TestInAPlan:
    @pytest.mark.parametrize(("where", "denied_by"), PLAN_DENIES)
    def test_a_certain_deny_leaves_the_delete_conditional(
        self, engine: HybridEngine, where: str, denied_by: str
    ) -> None:
        assert_conditional(archive_write(engine, plan(where, DELETE)), denied_by)

    def test_without_a_deny_neither_open_point_is_named(self, engine: HybridEngine) -> None:
        """A role of a plan rests on its ARN, known only at apply, whatever is denied."""
        threat = archive_write(engine, plan(None, DELETE))

        assert threat is not None
        points = open_points(threat)
        assert VERSIONED not in points and NO_DENY not in points, points
        assert cited(threat) == [DELETE]

    @pytest.mark.parametrize(("where", "denied_by"), PLAN_DENIES)
    def test_a_role_that_may_also_put_keeps_its_write(
        self, engine: HybridEngine, where: str, denied_by: str
    ) -> None:
        threat = archive_write(engine, plan(where, DELETE, PUT))

        assert threat is not None
        assert cited(threat) == [PUT]
        points = open_points(threat)
        assert denied_by not in points and VERSIONED not in points, points

"""Every function another stream implements says so, by name, until that stream lands.

A stream that implements a function removes its row here and adds its own tests.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from threatcode import cli
from threatcode.agentcore import access, normalize
from threatcode.iam import roles
from threatcode.models.threat import HopKind, ReachCertainty

NOTHING: Any = None

STUBS: list[tuple[str, str, Callable[[], object]]] = [
    ("ROLES", "attribute_shape", lambda: roles.attribute_shape("aws_iam_role", NOTHING, "Arn")),
    (
        "ROLES",
        "policy_value",
        lambda: roles.policy_value(NOTHING, NOTHING, roles.ValuePosition.ARN),
    ),
    ("ROLES", "node_arn", lambda: roles.node_arn(NOTHING)),
    ("ROLES", "role_policy", lambda: roles.role_policy(NOTHING, ("policy",), NOTHING)),
    ("ROLES", "assemble_roles", lambda: roles.assemble_roles(NOTHING)),
    ("ROLES", "role_facts", lambda: roles.role_facts(NOTHING, NOTHING, NOTHING)),
    (
        "NORMALIZE",
        "normalize",
        lambda: normalize.normalize(normalize.Dialect.TERRAFORM, "aws_s3_bucket", {}, None),
    ),
    ("ACCESS", "grant_scope", lambda: access.grant_scope(NOTHING, NOTHING)),
    ("ACCESS", "own_targets", lambda: access.own_targets(NOTHING, NOTHING)),
    ("ACCESS", "role_is_shared", lambda: access.role_is_shared(NOTHING, ())),
    (
        "ACCESS",
        "gate_state",
        lambda: access.gate_state(access.Gate.TARGET_HAS_EXECUTION_ROLE, NOTHING),
    ),
    (
        "ACCESS",
        "is_direct_finding",
        lambda: access.is_direct_finding(
            own=False,
            hop=HopKind.INFLUENCE,
            certainty=ReachCertainty.DEFINITE,
            scope=access.GrantScope.UNSCOPED,
            shared=False,
        ),
    ),
    (
        "ACCESS",
        "is_escalation_finding",
        lambda: access.is_escalation_finding(
            own=False, hop=HopKind.INFLUENCE, certainty=ReachCertainty.DEFINITE, without=None
        ),
    ),
    (
        "ACCESS",
        "is_unscoped_grant_finding",
        lambda: access.is_unscoped_grant_finding(
            certainty=ReachCertainty.DEFINITE,
            scope=access.GrantScope.UNSCOPED,
            reached_from_entry=True,
        ),
    ),
    ("ACCESS", "entry_points", lambda: access.entry_points(NOTHING, NOTHING)),
    ("ACCESS", "targets", lambda: access.targets(NOTHING, NOTHING)),
    ("ACCESS", "analysis_premises", lambda: access.analysis_premises(NOTHING)),
    ("ACCESS", "analyze", lambda: access.analyze(NOTHING, NOTHING, NOTHING)),
    ("ACCESS", "threats", lambda: access.threats(NOTHING, NOTHING, NOTHING)),
    (
        "OUTPUT",
        "exit code of scan",
        lambda: cli._scan_exit_code(NOTHING, has_findings=False, allow_unanalyzed=False),
    ),
]


@pytest.mark.parametrize(
    ("stream", "call"),
    [(stream, call) for stream, _, call in STUBS],
    ids=[f"{stream}-{name}" for stream, name, _ in STUBS],
)
def test_a_function_of_another_stream_names_the_stream(
    stream: str, call: Callable[[], object]
) -> None:
    with pytest.raises(NotImplementedError, match=rf"^stream {stream}: "):
        call()

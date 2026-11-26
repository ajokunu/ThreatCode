"""``RolePolicy.not_collected``: what a read of the account did not return of a policy."""

from __future__ import annotations

import pytest

from threatcode.iam.policy import OpaquePolicy, Policy
from threatcode.iam.roles import RolePolicy
from threatcode.models.threat import PolicyProvenance

LABEL = "aws_iam_role.agent#assume_role_policy"
MISSING = "what IAM holds about the role, which was not collected: it was denied"


def test_an_opaque_policy_may_say_what_was_not_collected() -> None:
    policy = RolePolicy(
        LABEL, PolicyProvenance.OPAQUE, OpaquePolicy("unknown", LABEL), not_collected=MISSING
    )
    assert policy.not_collected == MISSING


def test_by_default_a_policy_says_nothing_was_not_collected() -> None:
    policy = RolePolicy(LABEL, PolicyProvenance.OPAQUE, OpaquePolicy("unknown", LABEL))
    assert policy.not_collected == ""


def test_a_policy_that_was_read_was_collected() -> None:
    with pytest.raises(ValueError, match="not collected"):
        RolePolicy(
            LABEL,
            PolicyProvenance.RENDERED,
            Policy(statements=(), source=LABEL),
            not_collected=MISSING,
        )


def test_a_policy_whose_document_the_input_holds_was_collected() -> None:
    with pytest.raises(ValueError, match="not collected"):
        RolePolicy(
            LABEL,
            PolicyProvenance.OPAQUE,
            OpaquePolicy("no JSON", LABEL),
            stated=True,
            not_collected=MISSING,
        )

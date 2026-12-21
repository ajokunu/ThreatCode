"""Text that is the start of a secret's ARN may name the secret (stream ACCESS-11, item 11-2).

Secrets Manager finds a secret from part of its ARN (fact
aws.resource-policy.secret-id-spellings). Where the input does not state the secret's
ARN, ``access_adapters._could_be`` reads text that does not fit the whole shape of a
secret's ARN with ``_begins_an_arn_of``: the start of some ARN of a secret may be a part
of the candidate's, so a Deny-everyone policy attached by it may apply to the candidate.
Review S found the guard untested: with it returning False the whole suite passed, and
the policy attached by ``arn:aws:secretsmanager:us-east-1:123456789012:secret:`` counted
as another secret's, in a template and in a plan, so the paths to the sealed secret no
longer rested on it.

Each case runs through the real engine. ``test_the_guard_decides`` shows which of them
the guard decides: text that fits the shape of an ARN (a part of the name, the complete
ARN without its suffix) is decided by the name instead, and is kept here because it is
the same family of spelling.
"""

from __future__ import annotations

import pytest

from tests.test_agentcore.test_access_policy_spellings import (
    ANOTHER,
    MAY,
    SEALED_NAME,
    SECRET_PREFIX,
    _secret_in_plan,
    _template_secret,
)
from threatcode.agentcore import access_adapters
from threatcode.engine.hybrid import HybridEngine

SECRET_TYPE = access_adapters.NAMED_BY[("aws_secretsmanager_secret_policy", "secret_arn")]

# The start of an ARN of a secret, each a part the candidate's ARN may begin with
STARTS = [
    pytest.param(SECRET_PREFIX, id="up to and including secret:"),
    pytest.param(SECRET_PREFIX[:-1], id="up to secret"),
    pytest.param("arn:aws:secretsmanager:us-east-1:1234", id="up to a part of the account"),
    pytest.param("arn:aws:secretsmanager:", id="up to the service"),
]
# Text that fits the whole shape of a secret's ARN: the name decides, not the guard
WHOLE_SHAPES = [
    pytest.param(f"{SECRET_PREFIX}finance/sea", id="up to a part of the name"),
    pytest.param(f"{SECRET_PREFIX}{SEALED_NAME}", id="the complete ARN without its suffix"),
]
# The start of no ARN of a secret
NOT_STARTS = [
    pytest.param(f"{SECRET_PREFIX[:-2]}x", id="secret misspelled"),
    pytest.param("arn:aws:secretsmanager:us-east-1:123456789012:other:x", id="another type"),
]


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


class TestInATemplate:
    @pytest.mark.parametrize("named", [*STARTS, *WHOLE_SHAPES])
    def test_the_start_of_an_arn_may_name_the_secret(
        self, engine: HybridEngine, named: str
    ) -> None:
        assert _template_secret(engine, named) == MAY

    @pytest.mark.parametrize("named", NOT_STARTS)
    def test_the_start_of_no_arn_is_another_secret(self, engine: HybridEngine, named: str) -> None:
        assert _template_secret(engine, named) == ANOTHER


class TestInAPlan:
    """The secret's ARN is decided at apply, so no ARN of it is stated."""

    @pytest.mark.parametrize("named", [*STARTS, *WHOLE_SHAPES])
    def test_the_start_of_an_arn_may_name_the_secret(
        self, engine: HybridEngine, named: str
    ) -> None:
        assert _secret_in_plan(engine, named, arn_known=False) == MAY

    @pytest.mark.parametrize("named", NOT_STARTS)
    def test_the_start_of_no_arn_is_another_secret(self, engine: HybridEngine, named: str) -> None:
        assert _secret_in_plan(engine, named, arn_known=False) == ANOTHER


class TestTheGuard:
    @pytest.mark.parametrize(
        ("named", "decided", "begins"),
        [
            *[pytest.param(case.values[0], True, True, id=case.id) for case in STARTS],
            *[pytest.param(case.values[0], False, True, id=case.id) for case in WHOLE_SHAPES],
            *[pytest.param(case.values[0], True, False, id=case.id) for case in NOT_STARTS],
        ],
    )
    def test_the_guard_decides(self, named: str, decided: bool, begins: bool) -> None:
        """Which texts reach the guard (they do not fit the whole shape), and its answer."""
        shape = access_adapters._arn_shape(SECRET_TYPE.resource_type)
        assert shape is not None
        assert (shape.fullmatch(named) is None) is decided
        assert access_adapters._begins_an_arn_of(named, SECRET_TYPE.resource_type) is begins

"""Which resource a standalone resource policy names, by the spellings AWS accepts (ACCESS-9).

A policy that is a resource of its own names its target in a property: a bucket policy
its bucket, a secret policy its secret, a repository policy its repository, a DynamoDB
resource policy its table. ``access_adapters._is_another`` decided that such a policy
belonged to another resource wherever its text differed from the name or the ARN the
input states for the candidate. A secret has more than one spelling, though: Secrets
Manager finds a secret from its name, its complete ARN, or part of that ARN. A plan whose
secret policy named the sealed secret by its ARN without the six characters AWS adds
lost the Deny-everyone policy, and paths to the sealed secret appeared (stream ACCESS-8,
input a8/i86).

Now "another" is said only where the text cannot be any spelling of the candidate that
AWS accepts in that property (``access_adapters.NAMED_BY``, a recorded fact each);
otherwise the policy may apply and the path rests on it. Each kind is tested here
through the real engine, in a template where the input has one and in a plan, with the
policy attached by each accepted spelling, by a different complete ARN, and by text that
is a prefix of the candidate's name.
"""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from tests.test_agentcore.test_access_resource_policies import (
    ANALYST,
    ARCHIVE,
    ARCHIVE_POLICY,
    FIXTURE,
    REPORTER,
    SEALED,
    SEALED_POLICY,
    _deny,
    _with_further,
    paths,
    rests_on,
)
from tests.test_agentcore.test_access_unread import (
    PLAN,
    TEMPLATE,
    changed,
    load,
    prop,
    scan,
)
from threatcode.agentcore import access_adapters, capabilities, facts
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.threat import AssumptionKind, AttackPath

ACCOUNT = "123456789012"
SECRET_PREFIX = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:"
SEALED_NAME = "finance/sealed-credentials"
SEALED_ARN = f"{SECRET_PREFIX}{SEALED_NAME}-AbCdEf"
ARCHIVE_NAME = "agentcore-fixture-archive"
REPOSITORY_NAME = "shared/base-images"
TABLE_ARN = f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/orders"

# What a scan says of a policy and one candidate: it applies for certain (the path is
# gone), it may apply (the path rests on it), or it is about another resource
APPLIES = "applies"
MAY = "may apply"
ANOTHER = "another"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def _said(found: dict[tuple[str, str], AttackPath], entry: str, target: str, policy: str) -> str:
    path = found.get((entry, target))
    if path is None:
        return APPLIES
    if (AssumptionKind.LIMITED_BY, policy) in rests_on(path):
        return MAY
    return ANOTHER


# -- In a template --------------------------------------------------------------------------


def _template_secret(engine: HybridEngine, named: object) -> str:
    data = changed(FIXTURE, TEMPLATE, prop(SEALED_POLICY, "SecretId", value=named))
    found = paths(scan(engine, data, TEMPLATE))
    return _said(found, REPORTER, SEALED, f"{SEALED_POLICY}#ResourcePolicy")


def _template_bucket(engine: HybridEngine, named: object) -> str:
    document = _deny(Action="s3:*", Resource="*")
    data = changed(
        FIXTURE,
        TEMPLATE,
        _with_further,
        prop(ARCHIVE_POLICY, "Bucket", value=named),
        prop(ARCHIVE_POLICY, "PolicyDocument", value=document),
    )
    found = paths(scan(engine, data, TEMPLATE))
    return _said(found, ANALYST, ARCHIVE, f"{ARCHIVE_POLICY}#PolicyDocument")


class TestASecretPolicyInATemplate:
    """The secret's name is stated, its ARN is not: AWS makes the six characters."""

    @pytest.mark.parametrize(
        ("named", "said"),
        [
            # A secret's name is no identifier the input states for it (its Ref is its
            # ARN), so text equal to it may name it and is not proven to
            pytest.param(SEALED_NAME, MAY, id="its name"),
            pytest.param(f"{SECRET_PREFIX}{SEALED_NAME}-AbCdEf", MAY, id="a complete ARN"),
            pytest.param(f"{SECRET_PREFIX}{SEALED_NAME}", MAY, id="its ARN without the six"),
            pytest.param(f"{SECRET_PREFIX}finance/sealed", MAY, id="a shorter part of its ARN"),
            pytest.param(f"{SECRET_PREFIX}finance/other-AbCdEf", ANOTHER, id="another ARN"),
            pytest.param(
                f"{SECRET_PREFIX}{SEALED_NAME}-AbCdEfG", ANOTHER, id="seven characters after"
            ),
            # A name is matched whole: a part is found only of an ARN
            pytest.param("finance/sealed", ANOTHER, id="a prefix of its name"),
            pytest.param("arn:aws:s3:::finance", ANOTHER, id="an ARN of another service"),
        ],
    )
    def test_the_deny_everyone_policy(self, engine: HybridEngine, named: str, said: str) -> None:
        assert _template_secret(engine, named) == said


class TestASecretWhoseNameIsNotKnown:
    """A name with a part the input does not state is no name to compare with: an ARN of
    the right form may name the secret, whatever name it holds."""

    @pytest.mark.parametrize(
        "name",
        [
            pytest.param({"Fn::Sub": "${AWS::StackName}-sealed"}, id="a name with the stack's"),
            pytest.param({"Ref": "SecretName"}, id="a parameter"),
        ],
    )
    @pytest.mark.parametrize(
        "named",
        [
            pytest.param(f"{SECRET_PREFIX}mystack-sealed", id="a name that could be it"),
            pytest.param(f"{SECRET_PREFIX}totally-other", id="any other name"),
        ],
    )
    def test_the_policy_may_apply(self, engine: HybridEngine, name: object, named: str) -> None:
        data = changed(
            FIXTURE,
            TEMPLATE,
            prop(SEALED, "Name", value=name),
            prop(SEALED_POLICY, "SecretId", value=named),
        )
        data.setdefault("Parameters", {})["SecretName"] = {"Type": "String"}
        found = paths(scan(engine, data, TEMPLATE))

        assert _said(found, REPORTER, SEALED, f"{SEALED_POLICY}#ResourcePolicy") == MAY


class TestABucketPolicyInATemplate:
    """A bucket policy takes the bucket's name; an ARN with that name may be turned into
    it on the way to AWS, which no page settles."""

    @pytest.mark.parametrize(
        ("named", "said"),
        [
            pytest.param(ARCHIVE_NAME, APPLIES, id="its name"),
            pytest.param(f"arn:aws:s3:::{ARCHIVE_NAME}", MAY, id="its ARN"),
            pytest.param("arn:aws:s3:::someone-else", ANOTHER, id="another ARN"),
            pytest.param("agentcore-fixture-arch", ANOTHER, id="a prefix of its name"),
            pytest.param(f"arn:aws:s3:::{ARCHIVE_NAME[:-2]}", ANOTHER, id="a prefix as an ARN"),
        ],
    )
    def test_the_deny_everyone_policy(self, engine: HybridEngine, named: str, said: str) -> None:
        assert _template_bucket(engine, named) == said


# -- In a plan ------------------------------------------------------------------------------


def _set(data: dict[str, Any], address: str, **values: Any) -> None:
    """Set known values of one resource of a plan, everywhere the plan states them."""
    for change in data["resource_changes"]:
        if change["address"] == address:
            change["change"]["after"].update(values)
            unknown = change["change"].get("after_unknown") or {}
            for name in values:
                unknown.pop(name, None)
    for resource in data["planned_values"]["root_module"]["resources"]:
        if resource["address"] == address:
            resource["values"].update(values)
    for resource in data.get("configuration", {}).get("root_module", {}).get("resources", []):
        if resource["address"] == address:
            for name, value in values.items():
                resource.setdefault("expressions", {})[name] = {"constant_value": value}


def _plan(edits: dict[str, dict[str, Any]]) -> dict[str, Any]:
    data = copy.deepcopy(load(FIXTURE, PLAN))
    for address, values in edits.items():
        _set(data, address, **values)
    return data


PLAN_ANALYST = "aws_bedrockagentcore_agent_runtime.analyst"


def _plan_said(
    engine: HybridEngine, edits: dict[str, dict[str, Any]], target: str, policy: str
) -> str:
    found = paths(scan(engine, _plan(edits), PLAN))
    return _said(found, PLAN_ANALYST, target, f"{policy}#policy")


def _deny_all(action: str) -> str:
    return json.dumps(_deny(Action=action, Resource="*"))


SECRET_POLICY = "aws_secretsmanager_secret_policy.sealed"
SECRET = "aws_secretsmanager_secret.sealed"
BUCKET_POLICY = "aws_s3_bucket_policy.archive"
REPOSITORY_POLICY = "aws_ecr_repository_policy.images"
TABLE_POLICY = "aws_dynamodb_resource_policy.orders"


def _secret_in_plan(engine: HybridEngine, named: str, *, arn_known: bool) -> str:
    edits: dict[str, dict[str, Any]] = {SECRET_POLICY: {"secret_arn": named}}
    if arn_known:
        edits[SECRET] = {"arn": SEALED_ARN}
    return _plan_said(engine, edits, SECRET, SECRET_POLICY)


class TestASecretPolicyInAPlan:
    @pytest.mark.parametrize(
        ("named", "said"),
        [
            pytest.param(SEALED_ARN, APPLIES, id="its complete ARN"),
            pytest.param(SEALED_NAME, MAY, id="its name"),
            pytest.param(f"{SECRET_PREFIX}{SEALED_NAME}", MAY, id="its ARN without the six"),
            pytest.param(f"{SECRET_PREFIX}finance/sealed", MAY, id="a shorter part of its ARN"),
            pytest.param(f"{SECRET_PREFIX}{SEALED_NAME}-XyZabc", ANOTHER, id="another ARN"),
            pytest.param(
                f"arn:aws:secretsmanager:us-east-1:210987654321:secret:{SEALED_NAME}",
                ANOTHER,
                id="its ARN in another account",
            ),
            pytest.param("finance/sealed", ANOTHER, id="a prefix of its name"),
        ],
    )
    def test_with_its_arn_known(self, engine: HybridEngine, named: str, said: str) -> None:
        assert _secret_in_plan(engine, named, arn_known=True) == said

    @pytest.mark.parametrize(
        ("named", "said"),
        [
            pytest.param(SEALED_NAME, MAY, id="its name"),
            pytest.param(SEALED_ARN, MAY, id="a complete ARN"),
            pytest.param(f"{SECRET_PREFIX}{SEALED_NAME}", MAY, id="its ARN without the six"),
            pytest.param(f"{SECRET_PREFIX}finance/other-AbCdEf", ANOTHER, id="another ARN"),
            pytest.param("finance/sealed", ANOTHER, id="a prefix of its name"),
        ],
    )
    def test_with_its_arn_unknown(self, engine: HybridEngine, named: str, said: str) -> None:
        assert _secret_in_plan(engine, named, arn_known=False) == said

    def test_the_input_of_stream_access_8_keeps_its_deny(self, engine: HybridEngine) -> None:
        """The plan of the fixture with the sealed secret's ARN known and its policy
        attached by that ARN without the six characters: before, the Deny-everyone policy
        dropped out and both agents had a path to the sealed secret that rested on
        nothing of it. Now each path rests on the policy, which may apply."""
        data = _plan(
            {
                SECRET: {"arn": SEALED_ARN},
                SECRET_POLICY: {"secret_arn": f"{SECRET_PREFIX}{SEALED_NAME}"},
            }
        )
        found = paths(scan(engine, data, PLAN))

        for entry in (PLAN_ANALYST, "aws_bedrockagentcore_agent_runtime.reporter"):
            path = found[(entry, SECRET)]
            assert (AssumptionKind.LIMITED_BY, f"{SECRET_POLICY}#policy") in rests_on(path)


class TestABucketPolicyInAPlan:
    @pytest.mark.parametrize(
        ("named", "said"),
        [
            pytest.param(ARCHIVE_NAME, APPLIES, id="its name"),
            pytest.param(f"arn:aws:s3:::{ARCHIVE_NAME}", MAY, id="its ARN"),
            pytest.param("arn:aws:s3:::someone-else", ANOTHER, id="another ARN"),
            pytest.param("agentcore-fixture-arch", ANOTHER, id="a prefix of its name"),
        ],
    )
    def test_the_deny_everyone_policy(self, engine: HybridEngine, named: str, said: str) -> None:
        edits = {BUCKET_POLICY: {"bucket": named, "policy": _deny_all("s3:*")}}
        assert _plan_said(engine, edits, "aws_s3_bucket.archive", BUCKET_POLICY) == said


class TestARepositoryPolicyInAPlan:
    @pytest.mark.parametrize(
        ("named", "said"),
        [
            pytest.param(REPOSITORY_NAME, APPLIES, id="its name"),
            pytest.param(
                f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/{REPOSITORY_NAME}", MAY, id="its ARN"
            ),
            pytest.param(
                f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/shared/other",
                ANOTHER,
                id="another ARN",
            ),
            pytest.param("shared/base", ANOTHER, id="a prefix of its name"),
        ],
    )
    def test_the_deny_everyone_policy(self, engine: HybridEngine, named: str, said: str) -> None:
        edits = {REPOSITORY_POLICY: {"repository": named, "policy": _deny_all("ecr:*")}}
        assert _plan_said(engine, edits, "aws_ecr_repository.images", REPOSITORY_POLICY) == said


class TestATablePolicyInAPlan:
    @pytest.mark.parametrize(
        ("named", "arn", "said"),
        [
            pytest.param(TABLE_ARN, TABLE_ARN, APPLIES, id="its ARN, known"),
            pytest.param(TABLE_ARN, None, MAY, id="its ARN, unknown"),
            pytest.param(f"{TABLE_ARN}-2", TABLE_ARN, ANOTHER, id="another ARN"),
            pytest.param(f"{TABLE_ARN}-2", None, ANOTHER, id="another ARN, its own unknown"),
            pytest.param(
                f"{TABLE_ARN}/stream/2026-11-24T00:00:00.000", None, ANOTHER, id="its stream"
            ),
            pytest.param(TABLE_ARN[:-2], None, ANOTHER, id="a prefix of its name"),
        ],
    )
    def test_the_deny_everyone_policy(
        self, engine: HybridEngine, named: str, arn: str | None, said: str
    ) -> None:
        edits: dict[str, dict[str, Any]] = {
            TABLE_POLICY: {"resource_arn": named, "policy": _deny_all("dynamodb:*")}
        }
        if arn is not None:
            edits["aws_dynamodb_table.orders"] = {"arn": arn}
        assert _plan_said(engine, edits, "aws_dynamodb_table.orders", TABLE_POLICY) == said


# -- The table of spellings -------------------------------------------------------------------


class TestTheSpellings:
    def test_every_standalone_resource_policy_has_its_spellings(self) -> None:
        held = {
            (access_adapters._holder_type(holder), holder.names_target)
            for described in capabilities.SERVICE_POLICIES
            for holder in described.holders
            if holder.names_target
        }
        assert held == set(access_adapters.NAMED_BY)

    def test_each_rests_on_a_verified_fact_that_names_what_uses_it(self) -> None:
        registry = facts.load_facts()
        verified = {item.id for item in registry.verified}
        for named_by in access_adapters.NAMED_BY.values():
            assert named_by.fact in verified
            (item,) = [entry for entry in registry if entry.id == named_by.fact]
            assert any("NAMED_BY" in use for use in item.used_by)

    def test_each_resource_type_has_an_arn_format(self) -> None:
        for named_by in access_adapters.NAMED_BY.values():
            assert access_adapters._arn_shape(named_by.resource_type) is not None

    @pytest.mark.parametrize(
        ("named", "said"),
        [
            pytest.param(f"{SECRET_PREFIX}{SEALED_NAME}", MAY, id="its ARN without the six"),
            pytest.param(f"{SECRET_PREFIX}finance/other-AbCdEf", MAY, id="another name"),
            pytest.param(
                f"arn:aws:secretsmanager:us-east-1:210987654321:secret:{SEALED_NAME}-AbCdEf",
                ANOTHER,
                id="another account",
            ),
        ],
    )
    def test_a_kind_without_spellings_is_another_only_in_another_account(
        self, engine: HybridEngine, monkeypatch: pytest.MonkeyPatch, named: str, said: str
    ) -> None:
        """What an ARN is says this much and no more: an ARN of another partition,
        service, Region or account than the candidate's names another resource."""
        kept = {
            key: value
            for key, value in access_adapters.NAMED_BY.items()
            if key != ("aws_secretsmanager_secret_policy", "secret_arn")
        }
        monkeypatch.setattr(access_adapters, "NAMED_BY", kept)

        assert _secret_in_plan(engine, named, arn_known=True) == said

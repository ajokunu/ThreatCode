"""Every reason of a value the input does not state is unstated (ACCESS-18, A-1).

ACCESS-16 made a value of an agent that the input does not state leave of undetermined
owner every target it could be (a parameter, an import, a value known only after apply),
and left every other reason for which a part of a value is unknown as it was: such a
value named nothing and left nothing undetermined, so a target it could be was a definite
path "which is not its own" at full confidence. Review V6 proved two of them in a
template: an environment value looked up with ``Fn::FindInMap`` in a mapping that holds
a bucket's literal name, and a dynamic reference (``{{resolve:ssm:...}}``), each beside
that bucket.

The default is inverted (``access_adapters.UNSTATED_REASONS``): a reason is one the input
does not state unless the reason itself proves that the value names no resource
(``access_adapters.NAMES_NO_RESOURCE``, which says why for each, and holds none today), and
what a snapshot did not collect stays the rule of ``access.UnreadConfiguration``. A reason
added to ``ir.UnknownReason`` later is unstated by construction. Such a value is compared
as any value the input does not state: through each kind's name pattern with the text
around it, and as a whole map where a plan or a transform leaves the map unknown, except
the map a plan knows only after apply that the configuration does not set, which is the
provider's default (ACCESS-17, W-1).

A snapshot cannot carry these reasons: its values are text, or not collected.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_access_findings import scan, sub
from tests.test_agentcore.test_access_own_unmatched import (
    assert_definite_not_own,
    assert_undetermined,
    resource,
    rows,
    stack,
)
from tests.test_agentcore.test_access_own_whole_map import BILLING_AGENT, withheld_map
from tests.test_agentcore.test_access_region_rule import (
    RUNTIME,
    agent,
    analyze_plan,
    bucket,
    plan,
)
from threatcode.agentcore import access_adapters
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir import resolved as ir
from threatcode.ir.graph import InfraGraph
from threatcode.models.threat import ReachCertainty
from threatcode.parsers import detect_and_parse
from threatcode.parsers.cloudformation import CloudFormationParser

Json = dict[str, Any]

STATES = "Target states a name that value could be"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def held(why: str, clause: str = STATES, target: str = "Target", variable: str = "X") -> str:
    return (
        f"The environment variable {variable} of Agent holds a value which is not known "
        f"({why}), and {clause}, so whether {target} is the agent's own cannot be told, and "
        "it is taken not to be."
    )


# -- The reasons, by construction ------------------------------------------------------------


def test_every_reason_is_placed_once() -> None:
    """Each reason is unstated, unread, or listed with why its value names no resource."""
    unstated = access_adapters.UNSTATED_REASONS
    unread = access_adapters.UNREAD_REASONS
    named = frozenset(access_adapters.NAMES_NO_RESOURCE)
    assert unstated | unread | named == frozenset(ir.UnknownReason)
    assert not unstated & unread
    assert not unstated & named
    assert not unread & named
    assert unread == {ir.UnknownReason.NOT_COLLECTED}
    for reason, why in access_adapters.NAMES_NO_RESOURCE.items():
        assert why.strip(), reason


@pytest.mark.parametrize("reason", list(ir.UnknownReason), ids=lambda reason: reason.value)
def test_a_part_of_every_reason_but_not_collected_could_be_any_text(
    reason: ir.UnknownReason,
) -> None:
    """The default is unstated: only a reason that is written down otherwise is not."""
    part = ir.Unknown(reason, "detail")
    expected = (
        reason not in access_adapters.UNREAD_REASONS
        and reason not in access_adapters.NAMES_NO_RESOURCE
    )
    assert access_adapters.unstated_part(part) is expected
    assert expected is (reason is not ir.UnknownReason.NOT_COLLECTED)


# -- Review V6's two, in a template ----------------------------------------------------------

MAPPING = {"Bucket": {"us-east-1": {"Name": "beta-two"}, "eu-west-1": {"Name": "other"}}}
FIND = "looked up with Fn::FindInMap, which is not evaluated (Bucket)"
RESOLVE = (
    "a dynamic reference ({{resolve:...}}), which CloudFormation replaces by a value it "
    "fetches from Systems Manager or Secrets Manager when the stack is deployed "
    "(ssm:/app/bucket)"
)


@pytest.mark.parametrize("kind", ["bucket", "table", "secret"])
def test_a_value_looked_up_in_a_mapping_could_be_the_name_it_holds(
    engine: HybridEngine, kind: str
) -> None:
    """V6's repro: the mapping holds the bucket's literal name, and the lookup is not
    evaluated, so whether the agent means that bucket cannot be told."""
    value = {"Fn::FindInMap": ["Bucket", {"Ref": "AWS::Region"}, "Name"]}
    data = stack({"X": value}, Target=resource(kind, "beta-two"))
    data["Mappings"] = MAPPING
    assert_undetermined(scan(engine, data), "Target", held(FIND))


@pytest.mark.parametrize("kind", ["bucket", "table", "secret"])
def test_a_dynamic_reference_could_be_any_name(engine: HybridEngine, kind: str) -> None:
    """V6's repro: CloudFormation fetches the value from Systems Manager at deploy."""
    data = stack({"X": "{{resolve:ssm:/app/bucket}}"}, Target=resource(kind, "beta-two"))
    assert_undetermined(scan(engine, data), "Target", held(RESOLVE))


@pytest.mark.parametrize(
    ("value", "why"),
    [
        ({"Fn::Select": [0, {"Fn::Split": [",", "beta-two,x"]}]}, "Fn::Select"),
        ({"Ref": "Nowhere"}, "Nowhere"),
    ],
    ids=["intrinsic-not-evaluated", "undefined-reference"],
)
def test_every_other_reason_is_one_the_input_does_not_state(
    engine: HybridEngine, value: Json, why: str
) -> None:
    """A value the scan does not evaluate, and a reference to a name the template does not
    define, which a macro may still define, are text the input does not state."""
    data = stack({"X": value}, Target=resource("bucket", "beta-two"))
    (sentence,) = {row.own_undetermined for row in rows(scan(engine, data), "Target")}
    assert sentence.startswith("The environment variable X of Agent holds a value which is not")
    assert f"({why}))" in sentence
    assert {row.certainty for row in rows(scan(engine, data), "Target")} == {
        ReachCertainty.CONDITIONAL
    }


def test_the_known_text_around_such_a_part_scopes_it(engine: HybridEngine) -> None:
    """``{{resolve:ssm:/app/bucket}}-two`` ends in ``-two``: it could be ``beta-two`` and
    never ``gamma``, and never a memory's name, which holds no hyphen."""
    value = sub("{{resolve:ssm:/app/bucket}}-two")
    could = stack({"X": value}, Target=resource("bucket", "beta-two"))
    (sentence,) = {row.own_undetermined for row in rows(scan(engine, could), "Target")}
    assert "and Target states a name that value could be" in sentence
    for kind, name in (("bucket", "gamma"), ("memory", None), ("memory", "beta_two")):
        cannot = stack({"X": value}, Target=resource(kind, name))
        assert_definite_not_own(scan(engine, cannot), "Target")


# -- The controls ----------------------------------------------------------------------------


def test_a_stated_match_stays_the_agent_s_own(engine: HybridEngine) -> None:
    data = stack(
        {"X": "beta-two", "Y": "{{resolve:ssm:/app/bucket}}"},
        Target=resource("bucket", "beta-two"),
    )
    assert {(row.own, row.own_undetermined) for row in rows(scan(engine, data), "Target")} == {
        (True, "")
    }


def test_a_region_code_no_resource_states_still_adds_nothing(engine: HybridEngine) -> None:
    data = stack({"AWS_REGION": "us-east-1"}, Target=resource("bucket", None))
    assert_definite_not_own(scan(engine, data), "Target")


# -- A Terraform plan ------------------------------------------------------------------------

BUCKET = "aws_s3_bucket.beta_two"
NO_MARKS = (
    "left out of the planned values of a resource for which the plan holds no "
    "after_unknown, so it may be set after apply or not set at all"
)


def without_marks(data: Json) -> Json:
    for change in data["resource_changes"]:
        if change["address"] == RUNTIME:
            del change["change"]["after_unknown"]
    return data


def test_a_map_a_plan_without_unknown_marks_leaves_out_could_hold_any_value(
    engine: HybridEngine,
) -> None:
    """A plan that marks nothing unknown and leaves the map out: it may be set after
    apply, so any variable of it could hold any value."""
    report = analyze_plan(engine, without_marks(plan([*agent(None), bucket("beta-two")])))
    text = (
        f"A variable of the map of environment variables of {RUNTIME} could hold any value, "
        f"as the map is a value which is not known ({NO_MARKS}), and {BUCKET} states a name "
        f"that value could be, so whether {BUCKET} is the agent's own cannot be told, and it "
        "is taken not to be."
    )
    assert_undetermined(report, BUCKET, text, RUNTIME)


def test_a_map_the_provider_computes_stays_its_default(engine: HybridEngine) -> None:
    """The decided exception (ACCESS-17, W-1): a map known only after apply that the
    configuration does not set names nothing."""
    report = analyze_plan(engine, plan([*agent(None, True), bucket("beta-two")]))
    assert_definite_not_own(report, BUCKET, RUNTIME)


def test_a_map_with_its_unknown_marks_stays_as_it_was(engine: HybridEngine) -> None:
    report = analyze_plan(engine, plan([*agent({"X": "gamma"}), bucket("beta-two")]))
    assert_definite_not_own(report, BUCKET, RUNTIME)


def test_a_map_a_transform_rewrites_could_hold_any_value() -> None:
    """A macro over the template can write any map: the map is unknown as a whole for the
    reason TRANSFORM, which the same reasons place."""
    data = stack({"X": "gamma"}, Target=resource("bucket", "beta-two"))
    data["Transform"] = "Rewrite"
    graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data))
    node = only_scope(graph).nodes["Agent"]
    value = node.attribute(("EnvironmentVariables",))
    assert isinstance(value, ir.Scalar)
    assert [part.reason for part in value.segments if isinstance(part, ir.Unknown)] == [
        ir.UnknownReason.TRANSFORM
    ]
    found = access_adapters.environment_unstated(node, only_scope(graph))
    assert found is not None
    assert found.forms == (access_adapters.ANY_VALUE,)


def test_a_map_a_snapshot_did_not_collect_is_not_unstated(tmp_path: Path) -> None:
    """What a snapshot did not collect stays the rule of ``access.UnreadConfiguration``."""
    path = withheld_map(tmp_path)
    graph = InfraGraph.from_parsed(detect_and_parse(path))
    node = only_scope(graph).nodes[BILLING_AGENT]
    assert access_adapters.environment_unstated(node, only_scope(graph)) is None

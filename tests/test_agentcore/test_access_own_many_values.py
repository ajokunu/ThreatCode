"""The sentence names every value (ACCESS-18, A-5).

Each ``not_own`` sentence of the rule of a value the input does not state named the first
such value of the agent that bears on the target, while the agent may have more: in the
corpus, Explorer holds four more imported values, Discovery four and DocumentClassifier
two (``access.Rivals.unstated_doubt``).

The sentence now names every value of the agent that bears on the target, in a stable
order: its environment variables by name, then its map of them as a whole, then its
container URI (``access._holder_order``). The first is said as before, with what of it the
input does not state; the others are named after it by what holds them, at most
``access.OTHER_VARIABLES_NAMED`` variables by name and then how many more, so that the
sentence stays short. A sentence of one value is as it was, and a value that cannot be an
identifier of the target is not named.
"""

from __future__ import annotations

import pytest

from tests.test_agentcore.test_access_findings import scan, sub
from tests.test_agentcore.test_access_own_unmatched import (
    assert_undetermined,
    resource,
    rows,
    stack,
)
from tests.test_agentcore.test_access_own_unstated import with_uri
from threatcode.agentcore import access
from threatcode.engine.hybrid import HybridEngine

IMPORTED = "which is not known (imported from another stack with Fn::ImportValue ({}))"
END = "so whether Target is the agent's own cannot be told, and it is taken not to be."


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def imports(*names: str) -> dict[str, object]:
    return {name: {"Fn::ImportValue": f"Export{name}"} for name in names}


def sentence(engine: HybridEngine, environment: dict[str, object], **resources: object) -> str:
    data = stack(environment, **resources)
    (found,) = {row.own_undetermined for row in rows(scan(engine, data), "Target")}
    return found


def test_every_value_that_bears_on_the_target_is_named(engine: HybridEngine) -> None:
    """The corpus case: imported values in several variables, and a parameter."""
    environment = {**imports("A2", "A1", "A3"), "B1": {"Ref": "P"}}
    text = (
        f"The environment variable A1 of Agent holds a value {IMPORTED.format('ExportA1')}, "
        "and Target states a name that value could be, and the values of the environment "
        "variables A2, A3 and B1, which the input does not state either, could be an "
        f"identifier of Target as well, {END}"
    )
    data = stack(environment, Target=resource("bucket", "beta-two"))
    assert_undetermined(scan(engine, data), "Target", text)


def test_the_order_is_that_of_the_names_not_of_the_map(engine: HybridEngine) -> None:
    forward = sentence(engine, imports("A1", "A2", "A3"), Target=resource("bucket", "beta-two"))
    backward = sentence(engine, imports("A3", "A2", "A1"), Target=resource("bucket", "beta-two"))
    assert forward == backward


def test_many_values_are_counted_past_a_few_names(engine: HybridEngine) -> None:
    names = [f"V{index}" for index in range(1, 9)]
    text = sentence(engine, imports(*names), Target=resource("bucket", "beta-two"))
    assert access.OTHER_VARIABLES_NAMED == 4
    assert "the values of the environment variables V2, V3, V4, V5 and 3 more variables," in text
    assert text.endswith(END)


def test_one_more_value_is_said_in_the_singular(engine: HybridEngine) -> None:
    text = sentence(engine, imports("A1", "A2"), Target=resource("bucket", "beta-two"))
    assert ", and the value of the environment variable A2, which the input does not" in text


def test_one_value_is_said_as_before(engine: HybridEngine) -> None:
    text = sentence(engine, imports("A1"), Target=resource("bucket", "beta-two"))
    assert text == (
        f"The environment variable A1 of Agent holds a value {IMPORTED.format('ExportA1')}, "
        f"and Target states a name that value could be, {END}"
    )


def test_a_value_that_cannot_be_an_identifier_of_the_target_is_not_named(
    engine: HybridEngine,
) -> None:
    """``${P}-x`` cannot be ``beta-two``: only the import is named."""
    environment = {**imports("A1"), "B1": sub("${P}-x")}
    text = sentence(engine, environment, Target=resource("bucket", "beta-two"))
    assert "B1" not in text


def test_the_container_uri_is_named_after_the_variables(engine: HybridEngine) -> None:
    repository = {"Type": "AWS::ECR::Repository", "Properties": {"RepositoryName": "agents"}}
    data = with_uri(stack(imports("A1"), Target=repository), {"Ref": "P"})
    (text,) = {row.own_undetermined for row in rows(scan(engine, data), "Target")}
    assert text.startswith("The environment variable A1 of Agent holds a value which is not")
    assert ", and the value of its container URI, which the input does not state either," in text

"""The reserved ``_tc`` key: how facts are stored, read and kept apart from the input."""

from __future__ import annotations

from typing import Any

import pytest

from threatcode.agentcore.normalize import (
    KIND_FACT,
    PROBLEM_FACT,
    TC_KEY,
    UNKNOWN,
    Dialect,
    Normalized,
    with_facts,
    without_facts,
)
from threatcode.engine.rules.matcher import evaluate_rule


class TestConstants:
    def test_the_reserved_key_and_the_unknown_value(self) -> None:
        assert TC_KEY == "_tc"
        assert UNKNOWN == "unknown"
        assert KIND_FACT == "kind"
        assert PROBLEM_FACT == "normalization_problem"

    def test_the_dialects(self) -> None:
        assert [dialect.value for dialect in Dialect] == ["cloudformation", "terraform"]


class TestWithFacts:
    def test_facts_go_under_the_reserved_key_of_a_copy(self) -> None:
        properties: dict[str, Any] = {"NetworkConfiguration": {"NetworkMode": "PUBLIC"}}

        stored = with_facts(properties, {"kind": "runtime", "network_mode": "public"})

        assert stored == {
            "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
            "_tc": {"kind": "runtime", "network_mode": "public"},
        }
        assert properties == {"NetworkConfiguration": {"NetworkMode": "PUBLIC"}}
        assert stored is not properties

    def test_the_other_properties_are_shared_not_copied(self) -> None:
        nested = {"NetworkMode": "PUBLIC"}

        stored = with_facts({"NetworkConfiguration": nested}, {"kind": "runtime"})

        assert stored["NetworkConfiguration"] is nested

    def test_a_second_writer_adds_to_the_facts_without_changing_the_first_copy(self) -> None:
        first = with_facts({"RoleName": "agent"}, {"is_agentcore_execution_role": True})

        second = with_facts(first, {"trusts_without_source_condition": UNKNOWN})

        assert second["_tc"] == {
            "is_agentcore_execution_role": True,
            "trusts_without_source_condition": "unknown",
        }
        assert first["_tc"] == {"is_agentcore_execution_role": True}
        assert second["_tc"] is not first["_tc"]

    def test_storing_the_same_fact_again_is_allowed(self) -> None:
        first = with_facts({}, {"kind": "runtime"})

        assert with_facts(first, {"kind": "runtime"})["_tc"] == {"kind": "runtime"}

    @pytest.mark.parametrize(
        ("stored", "again"),
        [("runtime", "gateway"), (True, False), (True, UNKNOWN), (True, "true"), (UNKNOWN, False)],
    )
    def test_two_writers_cannot_disagree_about_a_fact(self, stored: Any, again: Any) -> None:
        first = with_facts({}, {"fact": stored})

        with pytest.raises(ValueError, match="already stored with another value"):
            with_facts(first, {"fact": again})

    @pytest.mark.parametrize("name", ["", "a.b", ".", "kind."])
    def test_a_fact_name_is_one_path_step(self, name: str) -> None:
        with pytest.raises(ValueError, match="not a fact name"):
            with_facts({}, {name: True})

    @pytest.mark.parametrize("value", [None, 1, 0, 1.5, ["public"], {"mode": "public"}])
    def test_a_fact_is_true_false_or_text(self, value: Any) -> None:
        with pytest.raises(TypeError, match="true, false or text"):
            with_facts({}, {"fact": value})

    def test_a_fact_name_is_text(self) -> None:
        with pytest.raises(TypeError, match="a fact name is text"):
            with_facts({}, {1: True})  # type: ignore[dict-item]

    def test_a_reserved_key_that_is_not_a_mapping_is_refused(self) -> None:
        with pytest.raises(TypeError, match="not a mapping of facts"):
            with_facts({"_tc": "kind=runtime"}, {"kind": "runtime"})

    def test_no_facts_still_marks_the_resource_as_normalized(self) -> None:
        assert with_facts({"a": 1}, {}) == {"a": 1, "_tc": {}}


class TestWithoutFacts:
    def test_properties_without_the_key_are_returned_as_they_are(self) -> None:
        properties = {"BucketName": "uploads"}

        assert without_facts(properties) is properties

    def test_a_key_the_input_wrote_is_dropped_from_a_copy(self) -> None:
        properties = {"RoleArn": "arn", "_tc": {"kind": "memory", "inbound_auth": "custom_jwt"}}

        cleaned = without_facts(properties)

        assert cleaned == {"RoleArn": "arn"}
        assert "_tc" in properties

    def test_facts_the_input_wrote_never_survive_into_stored_facts(self) -> None:
        forged = {"AuthorizerType": "NONE", "_tc": {"kind": "gateway", "inbound_auth": "aws_iam"}}

        stored = with_facts(without_facts(forged), {"kind": "gateway", "inbound_auth": "none"})

        assert stored["_tc"] == {"kind": "gateway", "inbound_auth": "none"}


class TestRulesFireOnDefiniteValuesOnly:
    """The operators a rule may use on a fact, against the three states of the fact."""

    @pytest.mark.parametrize(
        ("facts", "fires"),
        [
            ({"kind": "gateway", "inbound_auth": "none"}, True),
            ({"kind": "gateway", "inbound_auth": "aws_iam"}, False),
            ({"kind": "gateway", "inbound_auth": "unknown"}, False),
            ({"kind": "gateway"}, False),
            ({"kind": "gateway_target", "inbound_auth": "none"}, False),
            ({}, False),
        ],
    )
    def test_equals_on_a_named_value(self, facts: dict[str, Any], fires: bool) -> None:
        condition = {"_tc.kind": {"equals": "gateway"}, "_tc.inbound_auth": {"equals": "none"}}

        assert evaluate_rule(condition, with_facts({}, facts)) is fires

    @pytest.mark.parametrize(
        ("value", "fires"), [(False, True), (True, False), ("unknown", False), (None, False)]
    )
    def test_equals_on_a_yes_or_no_fact(self, value: object, fires: bool) -> None:
        condition = {"_tc.uses_customer_managed_key": {"equals": False}}
        properties = {"_tc": {} if value is None else {"uses_customer_managed_key": value}}

        assert evaluate_rule(condition, properties) is fires

    def test_the_operators_a_rule_must_not_use_fire_on_unknown(self) -> None:
        """Why the contract names them: each is true for a fact that is not determined."""
        unknown = {"_tc": {"has_execution_role": "unknown"}}

        assert evaluate_rule({"_tc.has_execution_role": {"is_true": True}}, unknown)
        assert evaluate_rule({"_tc.has_execution_role": {"not_equals": False}}, unknown)
        assert evaluate_rule({"_tc.has_execution_role": {"not_exists": True}}, {"_tc": {}})
        assert evaluate_rule({"_tc.has_execution_role": {"is_empty": True}}, {"_tc": {}})


def test_what_the_hook_returns() -> None:
    kept = Normalized(None, {"BucketName": "uploads"})
    typed = Normalized("aws_bedrockagentcore_agent_runtime", with_facts({}, {KIND_FACT: "runtime"}))

    assert kept.resource_type is None
    assert typed.properties == {"_tc": {"kind": "runtime"}}

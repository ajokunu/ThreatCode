"""The interface of the access analysis: caps, target ids, the role-level finding."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from threatcode.agentcore import access
from threatcode.agentcore.access import (
    MAX_ASSUME_DEPTH,
    MAX_LISTED_REACH_PER_ENTRY,
    MAX_PATH_THREATS_PER_ENTRY,
    AccessAnalysis,
    EntryPoint,
    Gate,
    GrantScope,
    Target,
    TargetKind,
    UnscopedGrant,
    external_target_id,
)
from threatcode.models.report import EntryKind
from threatcode.models.threat import (
    AssumptionKind,
    GrantEvidence,
    PathAssumption,
    PathClass,
    PolicyProvenance,
    ReachCertainty,
    path_rule_id,
)

GATE = PathAssumption(AssumptionKind.GATE, "Gateway", "The inbound auth is not known.")


def evidence(**overrides: Any) -> GrantEvidence:
    values: dict[str, Any] = {
        "role": "SharedRole",
        "policy": "SharedRole#Policies.0.PolicyDocument",
        "provenance": PolicyProvenance.RENDERED,
        "statement_index": 2,
        "action": "bedrock-agentcore:InvokeAgentRuntime",
        "resource": "arn:aws:bedrock-agentcore:*:*:runtime/*",
    }
    values.update(overrides)
    return GrantEvidence(**values)


class TestCaps:
    def test_the_caps_are_named_and_positive(self) -> None:
        assert MAX_ASSUME_DEPTH == 4
        assert MAX_PATH_THREATS_PER_ENTRY == 50
        assert MAX_LISTED_REACH_PER_ENTRY == 200
        assert MAX_LISTED_REACH_PER_ENTRY >= MAX_PATH_THREATS_PER_ENTRY
        assert access.MAX_REACH_VISITS == 1_000_000

    def test_the_enumerations(self) -> None:
        assert [gate.value for gate in Gate] == [
            "target_uses_iam_inbound_auth",
            "target_has_execution_role",
            "target_resource_policy_admits_caller",
            "target_is_own",
            "target_is_not_own",
        ]
        assert [scope.value for scope in GrantScope] == ["target", "unscoped", "undetermined"]
        assert [kind.value for kind in TargetKind] == ["node", "external"]

    def test_everything_public_is_defined(self) -> None:
        for name in access.__all__:
            assert hasattr(access, name), name
        assert sorted(access.__all__) == sorted(set(access.__all__))


class TestExternalTargets:
    def test_the_id_names_the_kind_and_the_scope(self) -> None:
        scope = "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/other"

        assert external_target_id("runtime", scope) == f"external:runtime:{scope}"

    def test_the_same_scope_is_the_same_target(self) -> None:
        assert external_target_id("secret", "<param:SecretArn>") == external_target_id(
            "secret", "<param:SecretArn>"
        )
        assert external_target_id("secret", "a") != external_target_id("memory", "a")

    @pytest.mark.parametrize(("kind", "scope"), [("", "a"), ("iam:role", "a"), ("runtime", "")])
    def test_a_kind_or_scope_that_cannot_name_a_target_is_refused(
        self, kind: str, scope: str
    ) -> None:
        with pytest.raises(ValueError):
            external_target_id(kind, scope)

    def test_a_target_says_whether_it_is_a_node(self) -> None:
        node = Target("RuntimeB", TargetKind.NODE, "runtime")
        outside = Target(external_target_id("runtime", "arn:x"), TargetKind.EXTERNAL, "runtime")

        assert node.kind is TargetKind.NODE
        assert outside.address.startswith(access.EXTERNAL_TARGET_PREFIX)


class TestEntryPoint:
    def test_a_runtime_is_an_entry_for_certain(self) -> None:
        entry = EntryPoint("RuntimeA", EntryKind.RUNTIME)

        assert entry.certainty is ReachCertainty.DEFINITE
        assert entry.assumptions == ()

    def test_a_gateway_whose_auth_is_not_known_is_a_conditional_entry(self) -> None:
        entry = EntryPoint("Gateway", EntryKind.GATEWAY, ReachCertainty.CONDITIONAL, (GATE,))

        assert entry.assumptions == (GATE,)

    def test_an_entry_is_conditional_exactly_when_it_rests_on_an_assumption(self) -> None:
        with pytest.raises(ValueError, match="exactly when"):
            EntryPoint("Gateway", EntryKind.GATEWAY, ReachCertainty.CONDITIONAL)
        with pytest.raises(ValueError, match="exactly when"):
            EntryPoint("Gateway", EntryKind.GATEWAY, ReachCertainty.DEFINITE, (GATE,))

    def test_an_unknown_entry_is_no_entry(self) -> None:
        with pytest.raises(ValueError, match="not an entry point"):
            EntryPoint("Gateway", EntryKind.GATEWAY, ReachCertainty.UNKNOWN)


class TestUnscopedGrant:
    def grant(self, **overrides: Any) -> UnscopedGrant:
        values: dict[str, Any] = {
            "role": "SharedRole",
            "capability": "runtime.invoke",
            "certainty": ReachCertainty.DEFINITE,
            "evidence": (evidence(),),
            "agents": ("RuntimeA", "RuntimeB"),
        }
        values.update(overrides)
        return UnscopedGrant(**values)

    def test_the_metadata_of_its_threat(self) -> None:
        assert self.grant().to_metadata() == {
            "path_class": "unscoped_grant",
            "capability": "runtime.invoke",
            "certainty": "definite",
            "evidence": [evidence().to_dict()],
            "agents": ["RuntimeA", "RuntimeB"],
        }

    def test_its_rule_id_follows_from_the_capability(self) -> None:
        grant = self.grant()

        assert (
            path_rule_id(PathClass.UNSCOPED_GRANT, grant.capability)
            == "AGENTCORE_UNSCOPED_RUNTIME_INVOKE"
        )

    def test_a_grant_of_unknown_certainty_is_not_a_finding(self) -> None:
        with pytest.raises(ValueError, match="unknown certainty"):
            self.grant(certainty=ReachCertainty.UNKNOWN)

    def test_it_needs_evidence_and_an_agent(self) -> None:
        with pytest.raises(ValueError, match="as evidence"):
            self.grant(evidence=())
        with pytest.raises(ValueError, match="no entry acts with"):
            self.grant(agents=())

    def test_a_conditional_finding_says_what_it_rests_on(self) -> None:
        """On the finding itself, or on a statement it cites: never on nothing."""
        with pytest.raises(ValueError, match="says what it rests on"):
            self.grant(certainty=ReachCertainty.CONDITIONAL)

        own = self.grant(certainty=ReachCertainty.CONDITIONAL, assumptions=(GATE,))
        cited = dataclasses.replace(evidence(), assumptions=(GATE,))
        by_its_statement = self.grant(certainty=ReachCertainty.CONDITIONAL, evidence=(cited,))

        assert own.to_metadata()["assumptions"] == [GATE.to_dict()]
        # What a statement rests on is on its evidence entry and is not repeated
        assert "assumptions" not in by_its_statement.to_metadata()
        assert by_its_statement.to_metadata()["evidence"][0]["assumptions"] == [GATE.to_dict()]

    def test_a_definite_finding_rests_on_nothing(self) -> None:
        with pytest.raises(ValueError, match="rests on no assumption"):
            self.grant(assumptions=(GATE,))
        assert "assumptions" not in self.grant().to_metadata()


def test_an_analysis_of_a_graph_without_agents_is_empty() -> None:
    empty = AccessAnalysis()

    assert empty.entries == ()
    assert empty.paths == ()
    assert empty.unscoped == ()
    assert empty.not_evaluable == ()
    assert empty.blast_radius == ()
    assert empty.operations == 0

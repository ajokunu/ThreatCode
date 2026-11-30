"""The output model of the access analysis: certainty, path evidence, ids, blast radius.

These tests pin what the streams that build on the model have to agree on: how a path
and a blast radius serialize, the fixed mapping from certainty to confidence and
severity, the rule id and threat id recipes, and that a report without any of it
serializes exactly as before.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Any

import pytest

from threatcode import iam
from threatcode.models.report import (
    AgentBlastRadius,
    AggregatedReach,
    EntryKind,
    NotEvaluable,
    NotEvaluableClass,
    NotEvaluableKind,
    NotEvaluableReason,
    Reach,
    ThreatReport,
)
from threatcode.models.threat import (
    CONDITIONAL_CONFIDENCE,
    DEFINITE_CONFIDENCE,
    NO_TARGET,
    ROLE_NOT_EVALUABLE_RULE_ID,
    AgentHop,
    AgentPath,
    AssumptionKind,
    BoundaryEvidence,
    GrantEvidence,
    HopKind,
    PathAssumption,
    PathClass,
    PolicyProvenance,
    ReachCertainty,
    Severity,
    Threat,
    ThreatSource,
    lower_severity,
    path_confidence,
    path_rule_id,
    path_severity,
    path_threat_id,
    weakest_certainty,
)

DEFINITE = ReachCertainty.DEFINITE
CONDITIONAL = ReachCertainty.CONDITIONAL
UNKNOWN = ReachCertainty.UNKNOWN

CONDITION = PathAssumption(
    AssumptionKind.CONDITION,
    "SharedRole#Policies.0.PolicyDocument[1]",
    "The statement has a Condition block, which is not evaluated.",
)


def evidence(**overrides: Any) -> GrantEvidence:
    values: dict[str, Any] = {
        "role": "SharedRole",
        "policy": "SharedRole#Policies.0.PolicyDocument",
        "provenance": PolicyProvenance.RENDERED,
        "statement_index": 1,
        "action": "bedrock-agentcore:GetMemory",
        "resource": "arn:aws:bedrock-agentcore:*:*:memory/*",
        "sid": "Memory",
    }
    values.update(overrides)
    return GrantEvidence(**values)


def hop(source: str, destination: str, **overrides: Any) -> AgentHop:
    values: dict[str, Any] = {
        "source": source,
        "destination": destination,
        "kind": HopKind.INFLUENCE,
        "capability": "memory.read",
        "certainty": DEFINITE,
        "evidence": (evidence(),),
    }
    values.update(overrides)
    return AgentHop(**values)


def direct_path(**overrides: Any) -> AgentPath:
    values: dict[str, Any] = {
        "entry": "RuntimeA",
        "target": "MemoryB",
        "capability": "memory.read",
        "hops": (hop("RuntimeA", "MemoryB"),),
    }
    values.update(overrides)
    return AgentPath(**values)


def escalation_path() -> AgentPath:
    """A runtime gains the role of a code interpreter and reads a secret with it."""
    first = hop(
        "RuntimeA",
        "Interpreter",
        kind=HopKind.ASSUME,
        capability="interpreter.invoke",
        evidence=(
            evidence(action="bedrock-agentcore:StartCodeInterpreterSession", resource="*"),
            evidence(action="bedrock-agentcore:InvokeCodeInterpreter", resource="*"),
        ),
    )
    second = hop(
        "Interpreter",
        "Secret",
        capability="secrets.read",
        certainty=CONDITIONAL,
        evidence=(
            evidence(
                role="InterpreterRole",
                policy="InterpreterRole#Policies.0.PolicyDocument",
                statement_index=0,
                sid=None,
                action="secretsmanager:GetSecretValue",
                resource="<node:Secret#arn>",
                assumptions=(CONDITION,),
            ),
        ),
    )
    return AgentPath("RuntimeA", "Secret", "secrets.read", (first, second))


def threat(**overrides: Any) -> Threat:
    values: dict[str, Any] = {
        "id": "abc",
        "title": "Agent can read another agent's memory",
        "description": "RuntimeA can read MemoryB.",
        "stride_category": "information_disclosure",
        "severity": Severity.HIGH,
        "source": ThreatSource.AGENT_PATH,
        "resource_type": "aws_bedrockagentcore_agent_runtime",
        "resource_address": "RuntimeA",
    }
    values.update(overrides)
    return Threat(**values)


class TestCertainty:
    def test_the_values_are_those_of_the_iam_evaluator(self) -> None:
        assert [c.value for c in ReachCertainty] == [c.value for c in iam.Certainty]
        for certainty in iam.Certainty:
            assert ReachCertainty(certainty.value).name == certainty.name

    def test_rank_orders_definite_over_conditional_over_unknown(self) -> None:
        assert DEFINITE.rank > CONDITIONAL.rank > UNKNOWN.rank

    @pytest.mark.parametrize(
        ("given", "expected"),
        [
            ([DEFINITE], DEFINITE),
            ([DEFINITE, DEFINITE], DEFINITE),
            ([DEFINITE, CONDITIONAL], CONDITIONAL),
            ([CONDITIONAL, DEFINITE, UNKNOWN], UNKNOWN),
        ],
    )
    def test_a_chain_is_as_sure_as_its_weakest_part(
        self, given: list[ReachCertainty], expected: ReachCertainty
    ) -> None:
        assert weakest_certainty(given) is expected
        assert weakest_certainty(iter(given)) is expected

    def test_the_weakest_of_nothing_is_refused(self) -> None:
        with pytest.raises(ValueError, match="no certainties"):
            weakest_certainty([])

    def test_definite_is_confidence_one_and_conditional_is_point_six(self) -> None:
        assert path_confidence(DEFINITE) == DEFINITE_CONFIDENCE == 1.0
        assert path_confidence(CONDITIONAL) == CONDITIONAL_CONFIDENCE == 0.6

    @pytest.mark.parametrize(
        ("base", "lowered"),
        [
            (Severity.CRITICAL, Severity.HIGH),
            (Severity.HIGH, Severity.MEDIUM),
            (Severity.MEDIUM, Severity.LOW),
            (Severity.LOW, Severity.INFO),
            (Severity.INFO, Severity.INFO),
        ],
    )
    def test_conditional_is_one_severity_level_lower(
        self, base: Severity, lowered: Severity
    ) -> None:
        assert lower_severity(base).value == lowered.value
        assert path_severity(base, CONDITIONAL).value == lowered.value
        assert path_severity(base, DEFINITE).value == base.value

    def test_unknown_reach_has_neither_confidence_nor_severity(self) -> None:
        with pytest.raises(ValueError, match="never a path threat"):
            path_confidence(UNKNOWN)
        with pytest.raises(ValueError, match="never a path threat"):
            path_severity(Severity.HIGH, UNKNOWN)

    def test_the_cap_of_each_provenance(self) -> None:
        assert {p.value: p.certainty_cap for p in PolicyProvenance} == {
            "rendered": DEFINITE,
            "vendored": DEFINITE,
            "recovered_assumed": CONDITIONAL,
            "opaque": UNKNOWN,
            "supplied": DEFINITE,
        }


class TestEvidence:
    def test_serializes_every_field(self) -> None:
        assert evidence(assumptions=(CONDITION,)).to_dict() == {
            "role": "SharedRole",
            "policy": "SharedRole#Policies.0.PolicyDocument",
            "provenance": "rendered",
            "statement_index": 1,
            "sid": "Memory",
            "action": "bedrock-agentcore:GetMemory",
            "resource": "arn:aws:bedrock-agentcore:*:*:memory/*",
            "assumptions": [
                {
                    "kind": "condition",
                    "subject": "SharedRole#Policies.0.PolicyDocument[1]",
                    "text": "The statement has a Condition block, which is not evaluated.",
                }
            ],
        }

    def test_a_statement_without_sid_serializes_null(self) -> None:
        assert evidence(sid=None).to_dict()["sid"] is None

    def test_an_opaque_policy_cannot_be_cited(self) -> None:
        with pytest.raises(ValueError, match="opaque"):
            evidence(provenance=PolicyProvenance.OPAQUE)

    def test_a_negative_statement_index_is_refused(self) -> None:
        with pytest.raises(ValueError, match="counts from 0"):
            evidence(statement_index=-1)

    def test_the_two_optional_keys_are_written_only_when_set(self) -> None:
        plain = evidence().to_dict()
        assert "supplied_from" not in plain and "boundary" not in plain

    def test_a_supplied_policy_names_its_file(self) -> None:
        made = evidence(
            policy="arn:aws:iam::123456789012:policy/agent-tools",
            provenance=PolicyProvenance.SUPPLIED,
            supplied_from="iam/agent-tools.json",
        )
        assert made.to_dict()["provenance"] == "supplied"
        assert made.to_dict()["supplied_from"] == "iam/agent-tools.json"

    @pytest.mark.parametrize(
        ("provenance", "supplied_from"),
        [(PolicyProvenance.SUPPLIED, ""), (PolicyProvenance.RENDERED, "iam/agent-tools.json")],
    )
    def test_a_file_is_named_exactly_when_the_policy_was_supplied(
        self, provenance: PolicyProvenance, supplied_from: str
    ) -> None:
        with pytest.raises(ValueError, match="supplied"):
            evidence(provenance=provenance, supplied_from=supplied_from)
        with pytest.raises(ValueError, match="supplied"):
            BoundaryEvidence("SharedRole#PermissionsBoundary", provenance, 0, None, supplied_from)

    def test_the_boundary_statement_that_lets_it_through(self) -> None:
        boundary = BoundaryEvidence(
            "SharedRole#PermissionsBoundary",
            PolicyProvenance.SUPPLIED,
            2,
            "UseMemory",
            "lab/agentcore/iam/lab-permissions-boundary.json",
        )
        assert evidence(boundary=boundary).to_dict()["boundary"] == {
            "policy": "SharedRole#PermissionsBoundary",
            "provenance": "supplied",
            "statement_index": 2,
            "sid": "UseMemory",
            "supplied_from": "lab/agentcore/iam/lab-permissions-boundary.json",
        }
        rendered = BoundaryEvidence("SharedRole#PermissionsBoundary", PolicyProvenance.RENDERED, 0)
        assert rendered.to_dict() == {
            "policy": "SharedRole#PermissionsBoundary",
            "provenance": "rendered",
            "statement_index": 0,
            "sid": None,
        }
        with pytest.raises(ValueError, match="opaque"):
            BoundaryEvidence("SharedRole#PermissionsBoundary", PolicyProvenance.OPAQUE, 0)
        with pytest.raises(ValueError, match="counts from 0"):
            BoundaryEvidence("SharedRole#PermissionsBoundary", PolicyProvenance.RENDERED, -1)


class TestHop:
    def test_serializes_every_field(self) -> None:
        gate = PathAssumption(AssumptionKind.GATE, "RuntimeB", "Inbound auth is not known.")
        made = hop("RuntimeA", "RuntimeB", certainty=CONDITIONAL, assumptions=(gate,))

        assert made.to_dict() == {
            "source": "RuntimeA",
            "destination": "RuntimeB",
            "kind": "influence",
            "capability": "memory.read",
            "certainty": "conditional",
            "evidence": [evidence().to_dict()],
            "assumptions": [gate.to_dict()],
        }

    def test_unknown_reach_is_never_a_hop(self) -> None:
        with pytest.raises(ValueError, match="never a hop"):
            hop("RuntimeA", "MemoryB", certainty=UNKNOWN)

    def test_a_hop_without_evidence_is_refused(self) -> None:
        with pytest.raises(ValueError, match="evidence"):
            hop("RuntimeA", "MemoryB", evidence=())

    def test_a_definite_hop_rests_on_no_assumption(self) -> None:
        with pytest.raises(ValueError, match="conditional, not definite"):
            hop("RuntimeA", "MemoryB", assumptions=(CONDITION,))
        with pytest.raises(ValueError, match="conditional, not definite"):
            hop("RuntimeA", "MemoryB", evidence=(evidence(assumptions=(CONDITION,)),))

    def test_a_conditional_hop_may_carry_assumptions(self) -> None:
        made = hop(
            "RuntimeA",
            "MemoryB",
            certainty=CONDITIONAL,
            evidence=(evidence(assumptions=(CONDITION,)),),
        )

        assert made.evidence[0].assumptions == (CONDITION,)


class TestAttackPath:
    def test_a_direct_path_serializes_with_its_certainty(self) -> None:
        assert direct_path().to_dict() == {
            "entry": "RuntimeA",
            "target": "MemoryB",
            "capability": "memory.read",
            "certainty": "definite",
            "hops": [hop("RuntimeA", "MemoryB").to_dict()],
        }

    def test_a_path_is_as_sure_as_its_weakest_hop(self) -> None:
        assert direct_path().certainty is DEFINITE
        assert escalation_path().certainty is CONDITIONAL

    def test_a_path_through_an_assumed_role_keeps_its_hops_in_order(self) -> None:
        serialized = escalation_path().to_dict()

        assert [h["kind"] for h in serialized["hops"]] == ["assume", "influence"]
        assert [h["destination"] for h in serialized["hops"]] == ["Interpreter", "Secret"]
        assert [e["action"] for e in serialized["hops"][0]["evidence"]] == [
            "bedrock-agentcore:StartCodeInterpreterSession",
            "bedrock-agentcore:InvokeCodeInterpreter",
        ]
        assert json.loads(json.dumps(serialized)) == serialized

    def test_a_path_has_at_least_one_hop(self) -> None:
        with pytest.raises(ValueError, match="at least one hop"):
            direct_path(hops=())

    def test_the_first_hop_starts_at_the_entry(self) -> None:
        with pytest.raises(ValueError, match="starts at its entry"):
            direct_path(entry="RuntimeB")

    def test_the_last_hop_ends_at_the_target(self) -> None:
        with pytest.raises(ValueError, match="ends at its target"):
            direct_path(target="MemoryA")

    def test_the_capability_is_that_of_the_last_hop(self) -> None:
        with pytest.raises(ValueError, match="that of its last hop"):
            direct_path(capability="memory.write")

    def test_only_an_assume_hop_is_followed(self) -> None:
        first = hop("RuntimeA", "RuntimeB", capability="runtime.invoke")
        second = hop("RuntimeB", "MemoryB")

        with pytest.raises(ValueError, match="only an assume hop"):
            AgentPath("RuntimeA", "MemoryB", "memory.read", (first, second))

    def test_hops_have_to_join(self) -> None:
        first = hop("RuntimeA", "Interpreter", kind=HopKind.ASSUME, capability="interpreter.invoke")
        second = hop("OtherInterpreter", "MemoryB")

        with pytest.raises(ValueError, match="starts where the hop before it ended"):
            AgentPath("RuntimeA", "MemoryB", "memory.read", (first, second))

    def test_the_last_hop_may_be_an_assume_hop(self) -> None:
        only = hop("RuntimeA", "AdminRole", kind=HopKind.ASSUME, capability="sts.assume")

        assert AgentPath("RuntimeA", "AdminRole", "sts.assume", (only,)).certainty is DEFINITE

    def test_candidates_order_by_certainty_then_hop_count(self) -> None:
        sure_and_short = direct_path()
        conditional_and_short = direct_path(
            hops=(hop("RuntimeA", "MemoryB", certainty=CONDITIONAL),)
        )
        conditional_and_long = escalation_path()
        first_assume = hop(
            "RuntimeA", "Interpreter", kind=HopKind.ASSUME, capability="interpreter.invoke"
        )
        sure_and_long = AgentPath(
            "RuntimeA", "Secret", "memory.read", (first_assume, hop("Interpreter", "Secret"))
        )
        candidates = [conditional_and_long, conditional_and_short, sure_and_long, sure_and_short]

        assert sorted(candidates, key=AgentPath.order_key) == [
            sure_and_short,
            sure_and_long,
            conditional_and_short,
            conditional_and_long,
        ]

    def test_the_order_is_total(self) -> None:
        to_b = direct_path()
        to_c = direct_path(target="MemoryC", hops=(hop("RuntimeA", "MemoryC"),))
        from_b = direct_path(entry="RuntimeB", hops=(hop("RuntimeB", "MemoryB"),))

        for shuffled in ([to_c, from_b, to_b], [from_b, to_b, to_c]):
            assert sorted(shuffled, key=AgentPath.order_key) == [to_b, to_c, from_b]


class TestRuleIds:
    @pytest.mark.parametrize(
        ("path_class", "capability", "rule_id"),
        [
            (PathClass.PATH, "memory.read", "AGENTCORE_PATH_MEMORY_READ"),
            (PathClass.PATH, "runtime.exec", "AGENTCORE_PATH_RUNTIME_EXEC"),
            (
                PathClass.PATH,
                "identity.mint_user_token",
                "AGENTCORE_PATH_IDENTITY_MINT_USER_TOKEN",
            ),
            (PathClass.PATH, "iam.pass_role_create", "AGENTCORE_PATH_IAM_PASS_ROLE_CREATE"),
            (PathClass.UNSCOPED_GRANT, "memory.read", "AGENTCORE_UNSCOPED_MEMORY_READ"),
            (PathClass.ROLE_NOT_EVALUABLE, "", "AGENTCORE_ROLE_NOT_EVALUABLE"),
        ],
    )
    def test_one_rule_id_per_class_and_capability(
        self, path_class: PathClass, capability: str, rule_id: str
    ) -> None:
        assert path_rule_id(path_class, capability) == rule_id

    def test_the_rule_id_of_a_role_that_is_not_evaluable_is_a_constant(self) -> None:
        assert path_rule_id(PathClass.ROLE_NOT_EVALUABLE) == ROLE_NOT_EVALUABLE_RULE_ID

    @pytest.mark.parametrize(
        "capability",
        ["", "Memory.Read", "memory read", "memory..read", ".read", "memory.", "1x", "a-b", "*"],
    )
    @pytest.mark.parametrize("path_class", [PathClass.PATH, PathClass.UNSCOPED_GRANT])
    def test_what_is_not_a_capability_id_is_refused(
        self, path_class: PathClass, capability: str
    ) -> None:
        with pytest.raises(ValueError, match="capability id"):
            path_rule_id(path_class, capability)

    def test_a_role_that_is_not_evaluable_takes_no_capability(self) -> None:
        with pytest.raises(ValueError, match="takes no capability"):
            path_rule_id(PathClass.ROLE_NOT_EVALUABLE, "memory.read")


class TestThreatIds:
    def test_the_recipe(self) -> None:
        seed = '["path","AGENTCORE_PATH_MEMORY_READ","RuntimeA","MemoryB","memory.read"]'
        expected = hashlib.sha256(seed.encode("ascii")).hexdigest()[:12]

        made = path_threat_id("AGENTCORE_PATH_MEMORY_READ", "RuntimeA", "MemoryB", "memory.read")

        assert made == expected
        assert len(made) == 12

    def test_the_id_is_pinned(self) -> None:
        """A change of the recipe changes every stored id; it has to be meant."""
        made = path_threat_id("AGENTCORE_PATH_MEMORY_READ", "RuntimeA", "MemoryB", "memory.read")

        assert made == "ffec1fd0b45b"

    def test_every_part_counts(self) -> None:
        base = ("AGENTCORE_PATH_MEMORY_READ", "RuntimeA", "MemoryB", "memory.read")
        ids = {path_threat_id(*base)}
        for position in range(4):
            changed = list(base)
            changed[position] += "x"
            ids.add(path_threat_id(*changed))

        assert len(ids) == 5

    def test_parts_cannot_run_into_each_other(self) -> None:
        """Joining with a separator would give these two findings one id."""
        first = path_threat_id("RULE", "a_b", "c", "cap")
        second = path_threat_id("RULE", "a", "b_c", "cap")
        quoted = path_threat_id("RULE", 'a","b', "c", "cap")
        plain = path_threat_id("RULE", "a", "b", "c")

        assert first != second
        assert quoted != plain

    def test_an_address_outside_ascii_has_an_id(self) -> None:
        made = path_threat_id("RULE", 'module.a.aws_x.y["kéy"]', NO_TARGET, "")

        assert len(made) == 12
        assert int(made, 16) >= 0

    def test_a_finding_about_a_role_has_no_target(self) -> None:
        assert NO_TARGET == ""
        unscoped = path_threat_id(
            "AGENTCORE_UNSCOPED_MEMORY_READ", "Role", NO_TARGET, "memory.read"
        )
        gap = path_threat_id(ROLE_NOT_EVALUABLE_RULE_ID, "Role", NO_TARGET, "")

        assert unscoped != gap


class TestThreat:
    def test_an_agent_path_is_a_source(self) -> None:
        assert ThreatSource.AGENT_PATH.value == "agent_path"
        assert [source.value for source in ThreatSource] == [
            "rule",
            "llm",
            "boundary",
            "secret",
            "scanner",
            "agent_path",
        ]

    def test_a_threat_without_a_path_serializes_as_before(self) -> None:
        serialized = threat(source=ThreatSource.RULE).to_dict()

        assert list(serialized) == [
            "id",
            "title",
            "description",
            "stride_category",
            "severity",
            "source",
            "resource_type",
            "resource_address",
            "mitigation",
            "rule_id",
            "confidence",
            "metadata",
            "mitre_techniques",
            "mitre_tactics",
        ]

    def test_a_path_threat_carries_its_path_last(self) -> None:
        path = escalation_path()
        made = threat(
            agent_path=path,
            rule_id=path_rule_id(PathClass.PATH, path.capability),
            severity=path_severity(Severity.HIGH, path.certainty),
            confidence=path_confidence(path.certainty),
        )
        serialized = made.to_dict()

        assert list(serialized)[-1] == "agent_path"
        assert serialized["agent_path"] == path.to_dict()
        assert serialized["source"] == "agent_path"
        assert serialized["severity"] == "medium"
        assert serialized["confidence"] == 0.6
        assert serialized["rule_id"] == "AGENTCORE_PATH_SECRETS_READ"


class TestBlastRadius:
    def radius(self) -> AgentBlastRadius:
        return AgentBlastRadius(
            agent="RuntimeA",
            kind=EntryKind.RUNTIME,
            roles=("SharedRole", "InterpreterRole"),
            reach=(
                Reach("memory.read", "MemoryA", DEFINITE, "SharedRole", own=True),
                Reach("memory.read", "MemoryB", DEFINITE, "SharedRole", threat_id="ffec1fd0b45b"),
                Reach("secrets.read", "Secret", CONDITIONAL, "InterpreterRole", hops=2),
                Reach("memory.read", "external:arn:aws:x", UNKNOWN, "SharedRole"),
            ),
            aggregated=(AggregatedReach("SharedRole", "image.pull", 120, CONDITIONAL),),
            truncated=True,
            not_evaluable=(
                NotEvaluable(
                    "InterpreterRole",
                    NotEvaluableKind.ROLE,
                    NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED,
                    "arn:aws:iam::aws:policy/SomePolicy",
                ),
            ),
        )

    def test_serializes_every_field(self) -> None:
        assert self.radius().to_dict() == {
            "agent": "RuntimeA",
            "kind": "runtime",
            "roles": ["SharedRole", "InterpreterRole"],
            "reach": [
                {
                    "capability": "memory.read",
                    "target": "MemoryA",
                    "certainty": "definite",
                    "role": "SharedRole",
                    "hops": 1,
                    "own": True,
                    "threat_id": "",
                },
                {
                    "capability": "memory.read",
                    "target": "MemoryB",
                    "certainty": "definite",
                    "role": "SharedRole",
                    "hops": 1,
                    "own": False,
                    "threat_id": "ffec1fd0b45b",
                },
                {
                    "capability": "secrets.read",
                    "target": "Secret",
                    "certainty": "conditional",
                    "role": "InterpreterRole",
                    "hops": 2,
                    "own": False,
                    "threat_id": "",
                },
                {
                    "capability": "memory.read",
                    "target": "external:arn:aws:x",
                    "certainty": "unknown",
                    "role": "SharedRole",
                    "hops": 1,
                    "own": False,
                    "threat_id": "",
                },
            ],
            "aggregated": [
                {
                    "role": "SharedRole",
                    "capability": "image.pull",
                    "targets": 120,
                    "certainty": "conditional",
                }
            ],
            "truncated": True,
            "not_evaluable": [
                {
                    "address": "InterpreterRole",
                    "kind": "role",
                    "reason": "managed_policy_not_vendored",
                    "reason_class": "outside_the_input",
                    "detail": "arn:aws:iam::aws:policy/SomePolicy",
                }
            ],
        }

    def test_an_agent_that_reaches_nothing_still_serializes_every_key(self) -> None:
        assert AgentBlastRadius("Gateway", EntryKind.GATEWAY).to_dict() == {
            "agent": "Gateway",
            "kind": "gateway",
            "roles": [],
            "reach": [],
            "aggregated": [],
            "truncated": False,
            "not_evaluable": [],
        }

    def test_reach_groups_by_capability_in_order(self) -> None:
        grouped = self.radius().by_capability()

        assert list(grouped) == ["memory.read", "secrets.read"]
        assert [entry.target for entry in grouped["memory.read"]] == [
            "MemoryA",
            "MemoryB",
            "external:arn:aws:x",
        ]

    def test_the_entry_kinds(self) -> None:
        assert [kind.value for kind in EntryKind] == ["runtime", "harness", "gateway"]


class TestReport:
    def report(self) -> ThreatReport:
        return ThreatReport(
            scanned_resources=3, input_file="template.yml", timestamp="2026-11-21", version="1"
        )

    def test_a_report_without_agents_serializes_as_before(self) -> None:
        report = self.report()
        report.add(threat(source=ThreatSource.RULE))

        serialized = report.to_dict()

        assert list(serialized) == [
            "schema_version",
            "version",
            "timestamp",
            "input_file",
            "scanned_resources",
            "summary",
            "total_threats",
            "threats",
            "attack_paths",
            "coverage",
        ]
        assert not report.incomplete

    def test_the_blast_radius_is_serialized_only_when_there_is_one(self) -> None:
        report = self.report()
        report.agent_blast_radius.append(AgentBlastRadius("RuntimeA", EntryKind.RUNTIME))

        serialized = report.to_dict()

        assert list(serialized)[-1] == "agent_blast_radius"
        assert serialized["agent_blast_radius"] == [
            AgentBlastRadius("RuntimeA", EntryKind.RUNTIME).to_dict()
        ]
        assert "not_evaluable" not in serialized
        assert json.loads(json.dumps(serialized)) == serialized

    def test_what_was_not_evaluated_is_serialized_only_when_there_is_any(self) -> None:
        report = self.report()
        gap = NotEvaluable(
            "UploadsBucket", NotEvaluableKind.RESOURCE, NotEvaluableReason.PROPERTIES_UNREADABLE
        )
        report.not_evaluable.append(gap)

        serialized = report.to_dict()

        assert serialized["not_evaluable"] == [
            {
                "address": "UploadsBucket",
                "kind": "resource",
                "reason": "properties_unreadable",
                "reason_class": "input_not_analyzed",
                "detail": "",
            }
        ]
        assert "agent_blast_radius" not in serialized

    def test_both_come_after_the_coverage_in_a_fixed_order(self) -> None:
        report = self.report()
        report.not_evaluable.append(
            NotEvaluable("Role", NotEvaluableKind.ROLE, NotEvaluableReason.POLICY_OPAQUE)
        )
        report.agent_blast_radius.append(AgentBlastRadius("RuntimeA", EntryKind.RUNTIME))

        assert list(report.to_dict())[-3:] == ["coverage", "agent_blast_radius", "not_evaluable"]

    def test_a_report_that_lists_input_that_was_not_analyzed_is_incomplete(self) -> None:
        report = self.report()
        cut_short = NotEvaluable(
            "Role", NotEvaluableKind.ROLE, NotEvaluableReason.RESOLUTION_TRUNCATED
        )
        report.not_evaluable.append(cut_short)

        assert report.incomplete
        assert report.unanalyzed() == [cut_short]

    def test_a_gap_whose_answer_lies_outside_the_input_leaves_the_report_complete(self) -> None:
        """It is listed and serialized all the same; it is not a reason to fail a scan."""
        report = self.report()
        outside = NotEvaluable("Role", NotEvaluableKind.ROLE, NotEvaluableReason.POLICY_OPAQUE)
        report.not_evaluable.append(outside)

        assert not report.incomplete
        assert report.unanalyzed() == []
        assert report.to_dict()["not_evaluable"] == [outside.to_dict()]

    def test_one_entry_of_the_first_class_among_others_makes_the_report_incomplete(self) -> None:
        report = self.report()
        outside = NotEvaluable("A", NotEvaluableKind.ROLE, NotEvaluableReason.ROLE_NOT_IN_INPUT)
        limit = NotEvaluable("B", NotEvaluableKind.ROLE, NotEvaluableReason.EVALUATION_LIMIT)
        report.not_evaluable.extend([outside, limit])

        assert report.incomplete
        assert report.unanalyzed() == [limit]

    def test_a_severity_filter_does_not_make_a_report_complete(self) -> None:
        """The info finding about a gap can be filtered out; the gap stays on the report."""
        report = self.report()
        report.add(threat(severity=Severity.INFO, rule_id=ROLE_NOT_EVALUABLE_RULE_ID))
        report.not_evaluable.append(
            NotEvaluable("Role", NotEvaluableKind.ROLE, NotEvaluableReason.EVALUATION_LIMIT)
        )

        report.threats = report.filter_by_severity(Severity.LOW)

        assert report.threats == []
        assert report.incomplete
        assert report.to_dict()["not_evaluable"][0]["reason"] == "evaluation_limit"

    def test_reports_do_not_share_their_lists(self) -> None:
        first, second = self.report(), self.report()
        first.not_evaluable.append(
            NotEvaluable("Role", NotEvaluableKind.ROLE, NotEvaluableReason.POLICY_OPAQUE)
        )
        first.agent_blast_radius.append(AgentBlastRadius("RuntimeA", EntryKind.RUNTIME))

        assert second.not_evaluable == []
        assert second.agent_blast_radius == []

    def test_every_reason_has_a_distinct_value(self) -> None:
        values = [reason.value for reason in NotEvaluableReason]

        assert len(values) == len(set(values))
        assert all(value == value.lower() and " " not in value for value in values)


class TestReasonClasses:
    """The two classes of "not evaluable", said in one place: on the reason itself."""

    INPUT_NOT_ANALYZED = {
        NotEvaluableReason.PROPERTIES_UNREADABLE,
        NotEvaluableReason.RESOLUTION_TRUNCATED,
        NotEvaluableReason.NORMALIZATION_FAILED,
        NotEvaluableReason.EVALUATION_LIMIT,
        NotEvaluableReason.ANALYSIS_ERROR,
        NotEvaluableReason.POLICY_UNREADABLE,
        NotEvaluableReason.NOT_COLLECTED,
    }
    OUTSIDE_THE_INPUT = {
        NotEvaluableReason.REWRITTEN_BY_TRANSFORM,
        NotEvaluableReason.ROLE_NOT_IN_INPUT,
        NotEvaluableReason.ROLE_REFERENCE_UNKNOWN,
        NotEvaluableReason.POLICY_OPAQUE,
        NotEvaluableReason.TRUST_POLICY_OPAQUE,
        NotEvaluableReason.BOUNDARY_OPAQUE,
        NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED,
        NotEvaluableReason.MANAGED_POLICY_UNKNOWN,
        NotEvaluableReason.ATTACHMENT_UNRESOLVED,
        NotEvaluableReason.SETTINGS_NOT_COLLECTED,
    }

    def test_the_two_classes_are_the_ones_the_decision_names(self) -> None:
        """Input present but not analyzed, against an answer outside the input."""
        by_class = {
            kind: {reason for reason in NotEvaluableReason if reason.reason_class is kind}
            for kind in NotEvaluableClass
        }

        assert by_class == {
            NotEvaluableClass.INPUT_NOT_ANALYZED: self.INPUT_NOT_ANALYZED,
            NotEvaluableClass.OUTSIDE_THE_INPUT: self.OUTSIDE_THE_INPUT,
        }
        assert [kind.value for kind in NotEvaluableClass] == [
            "input_not_analyzed",
            "outside_the_input",
        ]

    @pytest.mark.parametrize("reason", list(NotEvaluableReason), ids=lambda r: r.value)
    def test_every_reason_is_given_its_class_and_not_left_to_the_default(
        self, reason: NotEvaluableReason
    ) -> None:
        """A reason added later has to be put in the table, deliberately."""
        from threatcode.models import report

        assert reason in report._REASON_CLASSES

    @pytest.mark.parametrize("reason", list(NotEvaluableReason), ids=lambda r: r.value)
    def test_only_input_that_was_not_analyzed_leaves_a_scan_incomplete(
        self, reason: NotEvaluableReason
    ) -> None:
        entry = NotEvaluable("Thing", NotEvaluableKind.ROLE, reason)
        report = ThreatReport(not_evaluable=[entry])
        expected = reason in self.INPUT_NOT_ANALYZED

        assert reason.leaves_scan_incomplete is expected
        assert entry.leaves_scan_incomplete is expected
        assert report.incomplete is expected
        assert entry.to_dict()["reason_class"] == reason.reason_class.value

    def test_a_reason_nobody_classified_leaves_the_scan_incomplete(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unexplained gap must not read as a complete scan."""
        from threatcode.models import report

        reason = NotEvaluableReason.POLICY_OPAQUE
        assert not reason.leaves_scan_incomplete
        unlisted = {key: kind for key, kind in report._REASON_CLASSES.items() if key is not reason}
        monkeypatch.setattr(report, "_REASON_CLASSES", unlisted)

        assert reason.reason_class is NotEvaluableClass.INPUT_NOT_ANALYZED
        assert ThreatReport(
            not_evaluable=[NotEvaluable("R", NotEvaluableKind.ROLE, reason)]
        ).incomplete

    def test_the_class_is_written_between_the_reason_and_the_detail(self) -> None:
        entry = NotEvaluable("R", NotEvaluableKind.ROLE, NotEvaluableReason.ROLE_NOT_IN_INPUT, "d")

        assert entry.to_dict() == {
            "address": "R",
            "kind": "role",
            "reason": "role_not_in_input",
            "reason_class": "outside_the_input",
            "detail": "d",
        }


def test_a_frozen_path_cannot_be_changed_into_an_invalid_one() -> None:
    path = direct_path()

    with pytest.raises(ValueError, match="ends at its target"):
        replace(path, target="Elsewhere")

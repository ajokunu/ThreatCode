"""The findings of the access analysis as threats: ids, rule ids, severity, metadata, order."""

from __future__ import annotations

import json
from dataclasses import replace
from types import MappingProxyType
from typing import Any

from tests.test_agentcore.test_access_fakes import (
    AC,
    CAPABILITIES,
    CATALOG,
    MEMORY_READ,
    Catalog,
    Stack,
    allow,
    pattern,
)
from tests.test_agentcore.test_access_shapes import runtime_exec, shared_wildcard_role
from threatcode.agentcore import access
from threatcode.agentcore.access import (
    METADATA_AGENTS,
    METADATA_CAPABILITY,
    METADATA_CERTAINTY,
    METADATA_CLASS,
    METADATA_EVIDENCE,
    METADATA_REASONS,
    AccessAnalysis,
)
from threatcode.models.report import NotEvaluableReason
from threatcode.models.threat import (
    NO_TARGET,
    ROLE_NOT_EVALUABLE_RULE_ID,
    HopKind,
    PathClass,
    Severity,
    Threat,
    ThreatSource,
    path_rule_id,
    path_threat_id,
)


def threats_of(stack: Stack, catalog: Any = CATALOG) -> tuple[AccessAnalysis, list[Threat]]:
    graph = stack.graph()
    analysis = access.analyze(graph, stack.roles(), catalog, arns=stack.arns())
    return analysis, access.threats(analysis, catalog, graph)


def by_rule(threats: list[Threat], rule_id: str) -> list[Threat]:
    return [threat for threat in threats if threat.rule_id == rule_id]


class TestOrderAndIds:
    def test_paths_then_role_level_findings_then_roles_not_evaluable(self) -> None:
        stack = shared_wildcard_role()
        stack.role("Unreadable", opaque=("it is computed",))
        stack.runtime("ThirdRuntime", "Unreadable")

        analysis, threats = threats_of(stack)

        # The third runtime is one more target of the wildcard on runtimes
        assert len(analysis.paths) == 12
        classes = [threat.metadata[METADATA_CLASS] for threat in threats]
        assert classes == ["path"] * 12 + ["unscoped_grant"] * 5 + ["role_not_evaluable"]
        assert [threat.agent_path for threat in threats[:12]] == list(analysis.paths)
        assert all(threat.agent_path is None for threat in threats[12:])

    def test_every_threat_is_found_by_the_access_analysis(self) -> None:
        _, threats = threats_of(shared_wildcard_role())

        assert {threat.source for threat in threats} == {ThreatSource.AGENT_PATH}
        assert len({threat.id for threat in threats}) == len(threats) == 15

    def test_the_id_of_a_path_is_the_recipe_of_the_model(self) -> None:
        analysis, threats = threats_of(shared_wildcard_role())

        for path, threat in zip(analysis.paths, threats):
            rule_id = path_rule_id(PathClass.PATH, path.capability)
            assert threat.rule_id == rule_id
            assert threat.id == path_threat_id(rule_id, path.entry, path.target, path.capability)
        first = threats[0]
        assert (first.rule_id, first.resource_address) == (
            "AGENTCORE_PATH_MEMORY_READ",
            "BillingRuntime",
        )
        assert first.id == path_threat_id(
            "AGENTCORE_PATH_MEMORY_READ", "BillingRuntime", "SupportMemory", "memory.read"
        )

    def test_the_blast_radius_names_the_same_ids(self) -> None:
        analysis, threats = threats_of(shared_wildcard_role())
        named = {
            row.threat_id
            for radius in analysis.blast_radius
            for row in radius.reach
            if row.threat_id
        }

        assert named == {threat.id for threat in threats if threat.agent_path is not None}

    def test_the_title_of_a_rule_names_no_resource(self) -> None:
        _, threats = threats_of(shared_wildcard_role())
        titles: dict[str, set[str]] = {}
        for threat in threats:
            titles.setdefault(threat.rule_id, set()).add(threat.title)

        assert all(len(found) == 1 for found in titles.values())
        assert titles["AGENTCORE_PATH_MEMORY_READ"] == {
            "Agent reaches a resource that is not its own (memory.read)"
        }
        assert not any("Billing" in threat.title or "Support" in threat.title for threat in threats)

    def test_the_threats_are_plain_json(self) -> None:
        _, threats = threats_of(shared_wildcard_role())

        text = json.dumps([threat.to_dict() for threat in threats])

        assert json.loads(text)[0]["agent_path"]["hops"][0]["kind"] == "access"


class TestPathThreat:
    def path_threat(self, stack: Stack, capability: str) -> Threat:
        _, threats = threats_of(stack)
        return by_rule(threats, path_rule_id(PathClass.PATH, capability))[0]

    def test_a_definite_path_has_the_severity_of_its_capability(self) -> None:
        threat = self.path_threat(shared_wildcard_role(), "memory.read")

        assert (threat.severity, threat.confidence) == (Severity.HIGH, 1.0)
        assert threat.resource_type == "aws_bedrockagentcore_agent_runtime"
        assert threat.stride_category == "information_disclosure"

    def test_a_conditional_path_is_one_level_lower_and_less_confident(self) -> None:
        threat = self.path_threat(shared_wildcard_role(invoke_condition=True), "runtime.invoke")

        assert (threat.severity, threat.confidence) == (Severity.LOW, 0.6)
        assert threat.metadata[METADATA_CERTAINTY] == "conditional"
        assert "It holds if:" in threat.description
        assert "aws:ResourceTag/team" in threat.description

    def test_the_metadata_holds_the_class_the_capability_and_what_the_catalog_says(self) -> None:
        threat = self.path_threat(shared_wildcard_role(), "runtime.invoke")

        assert threat.metadata == {
            "summary": "Invoke another agent's runtime.",
            "owasp": {"agentic_top_10": ["ASI07"]},
            "mitre": {"techniques": ["T1078.004"]},
            "provenance": "docs-derived",
            METADATA_CLASS: "path",
            METADATA_CAPABILITY: "runtime.invoke",
            METADATA_CERTAINTY: "definite",
            "fingerprint_hint": f"{threat.agent_path.entry} -> {threat.agent_path.target}",
        }
        assert threat.mitre_techniques == ["T1078.004"]
        assert threat.mitre_tactics == ["TA0001", "TA0003", "TA0004", "TA0005"]
        assert threat.stride_category == "tampering"
        assert "Invoke another agent's runtime." in threat.description

    def test_the_description_lists_the_hops_with_their_statements(self) -> None:
        threat = self.path_threat(shared_wildcard_role(), "secrets.read")

        assert threat.description.startswith(
            "BillingRuntime is an agent and is taken to be prompt-injected."
        )
        assert "1. BillingRuntime -> Reports: interpreter.invoke (assume, definite)" in (
            threat.description
        )
        assert "2. Reports -> Warehouse: secrets.read (access, definite)" in threat.description
        assert "statement 0 of InterpreterRole#Policies.0.PolicyDocument" in threat.description

    def test_a_path_that_ends_in_a_gained_role_is_an_elevation_of_privilege(self) -> None:
        threat = self.path_threat(runtime_exec(wildcard=True), "runtime.exec")

        assert threat.stride_category == "elevation_of_privilege"
        assert threat.agent_path is not None and threat.agent_path.hops[-1].kind is HopKind.ASSUME

    def test_a_gateway_is_called_by_anyone(self) -> None:
        stack = Stack()
        stack.memory("Memory")
        stack.role("GatewayRole", [allow(MEMORY_READ, [pattern(AC, "memory/*")])])
        stack.gateway("Gateway", "GatewayRole", inbound_auth="none")

        threat = self.path_threat(stack, "memory.read")

        assert threat.description.startswith("Gateway accepts requests from anyone.")

    def test_what_the_catalog_holds_as_read_only_views_is_copied_as_plain_data(self) -> None:
        metadata = MappingProxyType(
            {
                "stride": "spoofing",
                "facts": ("iam.agentcore.memory-actions",),
                "severity": Severity.HIGH,
                "nested": MappingProxyType({"ids": frozenset({"b", "a"})}),
                "mitre": MappingProxyType({"techniques": ("T1213",), "tactics": ("TA0009",)}),
            }
        )
        read = next(entry for entry in CAPABILITIES if entry.id == "memory.read")
        catalog = Catalog([replace(read, metadata=metadata)])

        _, threats = threats_of(shared_wildcard_role(), catalog)
        threat = threats[0]

        assert threat.stride_category == "spoofing"
        assert (threat.mitre_techniques, threat.mitre_tactics) == (["T1213"], ["TA0009"])
        assert threat.metadata["facts"] == ["iam.agentcore.memory-actions"]
        assert threat.metadata["severity"] == "high"
        assert threat.metadata["nested"] == {"ids": ["a", "b"]}
        json.dumps(threat.to_dict())

    def test_a_stride_category_that_is_none_is_not_taken(self) -> None:
        read = next(entry for entry in CAPABILITIES if entry.id == "memory.read")
        catalog = Catalog([replace(read, metadata={"stride": "made_up", "mitre": "T1213"})])

        _, threats = threats_of(shared_wildcard_role(), catalog)

        assert threats[0].stride_category == "information_disclosure"
        assert threats[0].mitre_techniques == []

    def test_a_capability_the_catalog_no_longer_holds_still_gives_a_threat(self) -> None:
        stack = shared_wildcard_role()
        graph = stack.graph()
        analysis = access.analyze(graph, stack.roles(), CATALOG, arns=stack.arns())

        threats = access.threats(analysis, Catalog([]), graph)

        assert len(threats) == 15
        assert {threat.severity for threat in threats} == {Severity.MEDIUM}


class TestRoleLevelThreat:
    def test_it_is_about_the_role_and_carries_the_grant(self) -> None:
        analysis, threats = threats_of(shared_wildcard_role())
        (threat,) = by_rule(threats, "AGENTCORE_UNSCOPED_MEMORY_READ")
        grant = next(grant for grant in analysis.unscoped if grant.capability == "memory.read")

        assert (threat.resource_address, threat.resource_type) == ("AgentRole", "aws_iam_role")
        assert threat.id == path_threat_id(
            "AGENTCORE_UNSCOPED_MEMORY_READ", "AgentRole", NO_TARGET, "memory.read"
        )
        assert (threat.severity, threat.confidence) == (Severity.HIGH, 1.0)
        assert threat.metadata == grant.to_metadata()
        assert threat.metadata[METADATA_AGENTS] == ["BillingRuntime", "SupportRuntime"]
        assert threat.metadata[METADATA_EVIDENCE][0]["statement_index"] == 3
        assert threat.stride_category == "elevation_of_privilege"
        assert "BillingRuntime, SupportRuntime" in threat.description

    def test_a_conditional_grant_is_one_level_lower(self) -> None:
        _, threats = threats_of(shared_wildcard_role(invoke_condition=True))
        (threat,) = by_rule(threats, "AGENTCORE_UNSCOPED_RUNTIME_INVOKE")

        assert (threat.severity, threat.confidence) == (Severity.LOW, 0.6)
        assert threat.metadata["summary"] == "Invoke another agent's runtime."


class TestRoleNotEvaluableThreat:
    def stack(self) -> Stack:
        stack = Stack()
        stack.memory("Memory")
        stack.role(
            "NotesRole",
            opaque=("the policy is a parameter", "the policy is computed"),
            gaps=(NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED,),
        )
        stack.runtime("NotesRuntime", "NotesRole")
        stack.runtime("Orphan")
        return stack

    def test_one_threat_per_role_whatever_the_number_of_reasons(self) -> None:
        analysis, threats = threats_of(self.stack())

        assert [threat.resource_address for threat in threats] == ["NotesRole", "Orphan"]
        role = threats[0]
        assert role.rule_id == ROLE_NOT_EVALUABLE_RULE_ID
        assert role.id == path_threat_id(ROLE_NOT_EVALUABLE_RULE_ID, "NotesRole", NO_TARGET, "")
        assert (role.severity, role.confidence) == (Severity.INFO, 1.0)
        assert role.resource_type == "aws_iam_role"
        assert role.metadata[METADATA_CLASS] == "role_not_evaluable"
        assert METADATA_CAPABILITY not in role.metadata
        assert [reason["reason"] for reason in role.metadata[METADATA_REASONS]] == [
            "managed_policy_not_vendored",
            "policy_opaque",
        ]
        assert role.metadata[METADATA_REASONS] == [
            gap.to_dict() for gap in analysis.not_evaluable if gap.address == "NotesRole"
        ]

    def test_the_two_policies_that_could_not_be_read_are_one_reason_with_both_details(
        self,
    ) -> None:
        analysis, threats = threats_of(self.stack())
        opaque = next(
            gap for gap in analysis.not_evaluable if gap.reason is NotEvaluableReason.POLICY_OPAQUE
        )

        assert opaque.detail == "the policy is a parameter; the policy is computed"
        assert "policy opaque (the policy is a parameter; the policy is computed)" in (
            threats[0].description
        )
        assert threats[0].description.startswith("What the role NotesRole allows")

    def test_an_entry_whose_role_is_not_known_is_reported_on_the_entry(self) -> None:
        _, threats = threats_of(self.stack())
        orphan = threats[1]

        assert orphan.resource_type == "aws_bedrockagentcore_agent_runtime"
        assert orphan.description.startswith("What the role of Orphan allows")
        assert orphan.metadata[METADATA_REASONS] == [
            {
                "address": "Orphan",
                "kind": "role",
                "reason": "role_reference_unknown",
                "reason_class": "outside_the_input",
                "detail": "the input binds no role to this resource",
            }
        ]


def test_an_empty_analysis_has_no_threats() -> None:
    assert access.threats(AccessAnalysis(), CATALOG, Stack().graph()) == []

"""The capability catalog, checked against the service reference and the registry.

What each capability is meant to be is written here and not read from the
catalog, and the action sets of the published write-ups are read from the
registry's own wording, so a catalog that drifts from either fails.
"""

from __future__ import annotations

import dataclasses
import re

import pytest

from threatcode.agentcore import capabilities, facts, snapshots, tc_facts, validators
from threatcode.agentcore.capabilities import (
    CAPABILITIES,
    GATES,
    Capability,
    Gains,
    Gate,
    HopKind,
    On,
    Provenance,
    Requirement,
)
from threatcode.agentcore.model import Kind

AC = "bedrock-agentcore"
IAM_AUTH = Gate.TARGET_USES_IAM_INBOUND_AUTH
HAS_ROLE = Gate.TARGET_HAS_EXECUTION_ROLE
TRUSTS_SERVICE = Gate.TARGET_ROLE_TRUSTS_AGENTCORE

# id -> hop, gates, severity
EXPECTED: dict[str, tuple[str, tuple[Gate, ...], str]] = {
    "runtime.invoke": ("influence", (IAM_AUTH,), "medium"),
    "runtime.exec": ("assume", (IAM_AUTH,), "high"),
    "interpreter.invoke": ("assume", (HAS_ROLE,), "high"),
    "browser.drive": ("assume", (HAS_ROLE,), "high"),
    "memory.read": ("influence", (), "high"),
    "memory.write": ("influence", (), "high"),
    "image.pull": ("influence", (), "medium"),
    "identity.mint_user_token": ("influence", (), "high"),
    "vault.read": ("influence", (), "high"),
    "gateway.invoke": ("influence", (IAM_AUTH,), "medium"),
    "control.tamper": ("influence", (Gate.TARGET_IS_NOT_OWN,), "high"),
    "control.self_modify": ("influence", (Gate.TARGET_IS_OWN,), "medium"),
    "iam.pass_role_create.runtime": ("assume", (TRUSTS_SERVICE,), "high"),
    "iam.pass_role_create.harness": ("assume", (TRUSTS_SERVICE,), "high"),
    "iam.pass_role_create.code_interpreter": ("assume", (TRUSTS_SERVICE,), "high"),
    "iam.pass_role_create.browser": ("assume", (TRUSTS_SERVICE,), "high"),
    "sts.assume": ("assume", (Gate.TARGET_ROLE_TRUSTS_CALLER,), "high"),
    "lambda.modify": ("assume", (), "high"),
    "secrets.read": ("influence", (), "high"),
    "data.read": ("influence", (), "medium"),
    "data.write": ("influence", (), "medium"),
    "payments.process": ("influence", (), "high"),
}


def _names(requirement: Requirement) -> tuple[str, ...]:
    return tuple(action.split(":", 1)[1] for action in requirement.any_of)


def _replaced(monkeypatch: pytest.MonkeyPatch, capability_id: str, **change: object) -> None:
    catalog = tuple(
        dataclasses.replace(item, **change) if item.id == capability_id else item
        for item in CAPABILITIES
    )
    monkeypatch.setattr(capabilities, "CAPABILITIES", catalog)


def _claimed(fact_id: str) -> dict[str, list[str]]:
    """The action names a write-up fact lists per resource, read from its claim."""
    claim = facts.fact(fact_id).claim.split(":", 1)[1]
    found: dict[str, list[str]] = {}
    for part in claim.split(";"):
        resource, _, actions = part.strip().rstrip(".").partition(",")
        found[resource.strip()] = re.findall(r"\b(?:iam:)?[A-Z][A-Za-z]+[a-z]\b", actions)
    return found


class TestTheCatalogIsSound:
    def test_the_catalog_agrees_with_the_vendored_service_reference(self) -> None:
        assert capabilities.check_catalog() == []

    def test_every_action_is_an_action_aws_knows_spelt_as_aws_spells_it(self) -> None:
        actions = capabilities.all_actions()
        assert len(actions) > 55
        assert list(actions) == sorted(set(actions))
        assert validators.check_iam_actions(actions) == []

    def test_every_capability_cites_verified_facts(self) -> None:
        assert validators.check_citations(capabilities.citations()) == []
        assert len(capabilities.citations()) == len(CAPABILITIES)

    def test_the_capabilities_their_hops_gates_and_severities(self) -> None:
        actual = {
            item.id: (item.hop.value, item.gates, item.severity.value) for item in CAPABILITIES
        }
        assert actual == EXPECTED

    def test_only_an_assume_hop_is_transitive_and_says_which_role_it_gains(self) -> None:
        for item in CAPABILITIES:
            assert item.transitive == (item.hop is HopKind.ASSUME)
            assert (item.gains is not None) == item.transitive
        gained = {item.id: item.gains for item in CAPABILITIES if item.gains is not None}
        assert {k for k, v in gained.items() if v is Gains.TARGET_ROLE} == {
            "iam.pass_role_create.runtime",
            "iam.pass_role_create.harness",
            "iam.pass_role_create.code_interpreter",
            "iam.pass_role_create.browser",
            "sts.assume",
        }
        assert {k for k, v in gained.items() if v is Gains.TARGET_EXECUTION_ROLE} == {
            "runtime.exec",
            "interpreter.invoke",
            "browser.drive",
            "lambda.modify",
        }

    def test_everything_is_docs_derived_until_the_live_lab_has_run(self) -> None:
        assert {item.provenance for item in CAPABILITIES} == {Provenance.DOCS_DERIVED}
        assert {member.value for member in Provenance} == {"live-proven", "docs-derived"}

    def test_lookups(self) -> None:
        assert capabilities.capability("runtime.exec").id == "runtime.exec"
        with pytest.raises(KeyError):
            capabilities.capability("runtime.destroy")
        named = {item.id for item in capabilities.capabilities_naming("IAM:passrole")}
        assert named == {
            "control.tamper",
            "control.self_modify",
            "iam.pass_role_create.runtime",
            "iam.pass_role_create.harness",
            "iam.pass_role_create.code_interpreter",
            "iam.pass_role_create.browser",
        }
        assert capabilities.capabilities_naming("s3:ListBucket") == ()

    def test_only_lambda_modify_cites_xm_cyber(self) -> None:
        citing = [
            item.id
            for item in CAPABILITIES
            if any(f.startswith("research.xm.") for f in item.facts)
        ]
        assert citing == ["lambda.modify"]


class TestActionSets:
    def test_runtime_exec_takes_either_command_action_on_runtime_and_endpoint(self) -> None:
        item = capabilities.capability("runtime.exec")
        (need,) = item.needs
        assert _names(need) == ("InvokeAgentRuntimeCommand", "InvokeAgentRuntimeCommandShell")
        assert need.on is On.TARGET
        runtime, harness = item.targets
        assert (runtime.kind, runtime.resource_type) == (Kind.RUNTIME, f"{AC}:runtime")
        assert runtime.also == (f"{AC}:runtime-endpoint",)
        assert runtime.caveat == ""
        assert runtime.arn_formats == (
            "arn:${Partition}:bedrock-agentcore:${Region}:${Account}:runtime/${RuntimeId}",
        )
        # the harness rests on the write-up alone, and the catalog says so
        assert (harness.kind, harness.resource_type) == (Kind.HARNESS, f"{AC}:harness")
        assert "rests on the BeyondTrust write-up alone" in harness.caveat
        for action in need.any_of:
            entry = snapshots.iam_action(action)
            assert entry is not None and "harness" not in entry.resource_types

    def test_the_existing_resource_sets_are_the_ones_the_write_up_lists(self) -> None:
        claimed = _claimed("research.beyondtrust.existing-resource-permissions")
        assert set(claimed) == {"Runtime", "Harness", "Code Interpreter", "Custom Browser"}

        def first_of_each(capability_id: str) -> list[str]:
            return [_names(need)[0] for need in capabilities.capability(capability_id).needs]

        assert first_of_each("runtime.exec") == claimed["Runtime"] == claimed["Harness"]
        assert first_of_each("interpreter.invoke") == claimed["Code Interpreter"]
        assert first_of_each("browser.drive") == claimed["Custom Browser"]

    def test_interpreter_and_browser_are_two_action_conjunctions(self) -> None:
        interpreter = capabilities.capability("interpreter.invoke")
        assert [(_names(n), n.on) for n in interpreter.needs] == [
            (("StartCodeInterpreterSession",), On.TARGET),
            (("InvokeCodeInterpreter",), On.TARGET),
        ]
        (target,) = interpreter.targets
        assert target.resource_type == f"{AC}:code-interpreter-custom"  # not the AWS-owned one
        browser = capabilities.capability("browser.drive")
        assert [(_names(n), n.on) for n in browser.needs] == [
            (("StartBrowserSession",), On.TARGET),
            (("ConnectBrowserAutomationStream",), On.ANY_RESOURCE),
        ]
        assert browser.targets[0].resource_type == f"{AC}:browser-custom"

    def test_the_create_and_pass_role_sets_are_the_ones_the_write_up_lists(self) -> None:
        claimed = _claimed("research.beyondtrust.new-resource-permissions")
        by_resource = {
            "Runtime": "iam.pass_role_create.runtime",
            "Harness": "iam.pass_role_create.harness",
            "Code Interpreter": "iam.pass_role_create.code_interpreter",
            "Custom Browser": "iam.pass_role_create.browser",
        }
        assert set(claimed) == set(by_resource)
        for resource, capability_id in by_resource.items():
            item = capabilities.capability(capability_id)
            first = [need.any_of[0] for need in item.needs]
            listed = [a if a == "iam:PassRole" else f"{AC}:{a}" for a in claimed[resource]]
            assert first == listed, capability_id
            assert item.needs[0] == Requirement(("iam:PassRole",))
            (target,) = item.targets
            assert target.resource_type == "iam:role"
            assert target.declared_as == ("AWS::IAM::Role", "aws_iam_role")

    def test_what_is_created_is_asked_for_on_a_resource_that_does_not_exist_yet(self) -> None:
        item = capabilities.capability("iam.pass_role_create.runtime")
        shape = [(_names(n)[0], n.on, n.resource_types) for n in item.needs[1:]]
        assert shape == [
            ("CreateAgentRuntime", On.ANY_RESOURCE, ()),
            ("CreateAgentRuntimeEndpoint", On.NEW_RESOURCE, (f"{AC}:runtime",)),
            (
                "CreateWorkloadIdentity",
                On.NEW_RESOURCE,
                (f"{AC}:workload-identity", f"{AC}:workload-identity-directory"),
            ),
            (
                "InvokeAgentRuntimeCommand",
                On.NEW_RESOURCE,
                (f"{AC}:runtime", f"{AC}:runtime-endpoint"),
            ),
        ]

    def test_runtime_invoke_needs_the_runtime_and_its_endpoint(self) -> None:
        item = capabilities.capability("runtime.invoke")
        (need,) = item.needs
        assert need.any_of == (f"{AC}:InvokeAgentRuntime",)
        (target,) = item.targets
        assert target.also == (f"{AC}:runtime-endpoint",)
        assert "aws.runtime.endpoint-authorization" in item.facts

    def test_memory_reads_and_writes_are_the_actions_the_registry_names(self) -> None:
        claim = facts.fact("iam.agentcore.memory-actions").claim
        reads = re.findall(r"[A-Z][A-Za-z]+", claim.split("written with")[0])
        reads = [name for name in reads if name != "Memory"]
        assert list(_names(capabilities.capability("memory.read").needs[0])) == reads
        writes = set(_names(capabilities.capability("memory.write").needs[0]))
        assert {"CreateEvent", "DeleteEvent", "IngestData"} <= writes
        assert not writes & set(reads)
        for name in writes:
            entry = snapshots.iam_action(f"{AC}:{name}")
            assert entry is not None and "IsWrite" in entry.annotations, name
        for name in reads:
            entry = snapshots.iam_action(f"{AC}:{name}")
            assert entry is not None and "IsWrite" not in entry.annotations, name

    def test_an_image_pull_is_three_actions(self) -> None:
        needs = capabilities.capability("image.pull").needs
        assert [(n.any_of, n.on) for n in needs] == [
            (("ecr:BatchGetImage",), On.TARGET),
            (("ecr:GetDownloadUrlForLayer",), On.TARGET),
            (("ecr:GetAuthorizationToken",), On.ANY_RESOURCE),
        ]

    def test_updates_that_name_a_role_count_only_with_pass_role(self) -> None:
        for capability_id in ("control.tamper", "control.self_modify"):
            item = capabilities.capability(capability_id)
            (need,) = item.needs
            assert need.with_pass_role == (f"{AC}:UpdateAgentRuntime", f"{AC}:UpdateGateway")
            assert "iam:PassRole" in item.actions
            for action in need.with_pass_role:
                operation = snapshots.iam_operation(AC, action.split(":")[1])
                assert operation is not None
                assert "iam:PassRole" in operation.action_names
                assert operation.passed_to_services() == ("bedrock-agentcore.amazonaws.com",)
            # the updates whose own needs are not published are left out, and it says so
            assert f"{AC}:UpdateHarness" not in need.any_of
            assert f"{AC}:UpdateMemory" not in need.any_of
            assert any("UpdateHarness and UpdateMemory are not counted" in c for c in item.caveats)
        tamper = capabilities.capability("control.tamper")
        own = capabilities.capability("control.self_modify")
        assert tamper.needs == own.needs and tamper.targets == own.targets

    def test_the_vault_actions_each_fit_their_own_provider(self) -> None:
        item = capabilities.capability("vault.read")
        on_target, on_identity = item.needs
        assert on_target.any_of == on_identity.any_of
        assert on_identity.on is On.CALLER_WORKLOAD_IDENTITY
        fitting = {}
        for target in item.targets:
            assert target.also == (f"{AC}:token-vault",)
            fitting[target.resource_type] = [
                action
                for action in on_target.any_of
                if target.resource_type.split(":")[1]
                in (snapshots.iam_action(action) or pytest.fail(action)).resource_types
            ]
        assert fitting == {
            f"{AC}:apikeycredentialprovider": [f"{AC}:GetResourceApiKey"],
            f"{AC}:oauth2credentialprovider": [f"{AC}:GetResourceOauth2Token"],
            f"{AC}:paymentcredentialprovider": [f"{AC}:GetResourcePaymentToken"],
        }


class TestTargetsAndGates:
    def test_every_target_names_how_it_is_declared_and_has_an_arn_format(self) -> None:
        for item in CAPABILITIES:
            for target in item.targets:
                assert target.arn_formats, (item.id, target.resource_type)
                cloudformation, terraform = target.declared_as
                assert snapshots.has_resource_type(cloudformation), (item.id, cloudformation)
                assert terraform == "" or terraform.startswith("aws_"), (item.id, terraform)

    def test_targets_outside_agentcore(self) -> None:
        declared = {
            item.id: [t.declared_as for t in item.targets]
            for item in CAPABILITIES
            if all(t.kind is None for t in item.targets)
        }
        assert declared["lambda.modify"] == [("AWS::Lambda::Function", "aws_lambda_function")]
        assert declared["secrets.read"] == [
            ("AWS::SecretsManager::Secret", "aws_secretsmanager_secret")
        ]
        assert declared["image.pull"] == [("AWS::ECR::Repository", "aws_ecr_repository")]
        assert declared["sts.assume"] == [("AWS::IAM::Role", "aws_iam_role")]
        assert (
            declared["data.read"]
            == declared["data.write"]
            == [
                ("AWS::S3::Bucket", "aws_s3_bucket"),
                ("AWS::DynamoDB::Table", "aws_dynamodb_table"),
            ]
        )
        assert declared["payments.process"] == [("AWS::BedrockAgentCore::PaymentManager", "")]

    def test_every_gate_is_described_and_the_fact_gates_fit_the_fact_table(self) -> None:
        assert set(GATES) == set(Gate)
        for gate, info in GATES.items():
            assert info.meaning.strip(), gate
            for fact_id in info.facts:
                assert facts.is_verified(fact_id), (gate, fact_id)
            if info.fact is None:
                continue
            entry = tc_facts.fact(info.fact)
            assert info.value in entry.definite_values, gate
            for item in CAPABILITIES:
                if gate in item.gates:
                    kinds = {target.kind for target in item.targets}
                    assert kinds <= set(entry.kinds), (gate, item.id)
        assert GATES[IAM_AUTH].fact == "inbound_auth" and GATES[IAM_AUTH].value == "aws_iam"
        assert GATES[HAS_ROLE].fact == "has_execution_role" and GATES[HAS_ROLE].value == "true"

    def test_a_jwt_runtime_is_out_of_reach_of_the_iam_invoke_and_exec_actions(self) -> None:
        gated = {item.id for item in CAPABILITIES if IAM_AUTH in item.gates}
        assert gated == {"runtime.invoke", "runtime.exec", "gateway.invoke"}
        assert "research.beyondtrust.jwt-runtime-not-reachable" in GATES[IAM_AUTH].facts

    def test_a_role_is_exposed_only_where_one_is_attached(self) -> None:
        gated = {item.id for item in CAPABILITIES if HAS_ROLE in item.gates}
        assert gated == {"interpreter.invoke", "browser.drive"}
        assert "research.beyondtrust.role-optional" in GATES[HAS_ROLE].facts


class TestTamperedCatalogsAreCaught:
    def _with_need(self, item: Capability, need: Requirement) -> dict[str, object]:
        return {"needs": (need, *item.needs[1:])}

    def test_a_misspelt_action(self, monkeypatch: pytest.MonkeyPatch) -> None:
        item = capabilities.capability("gateway.invoke")
        need = Requirement((f"{AC}:invokegateway",))
        _replaced(monkeypatch, item.id, **self._with_need(item, need))
        assert validators.check_iam_actions(capabilities.all_actions()) == [
            "bedrock-agentcore:invokegateway: spell it as AWS does, bedrock-agentcore:InvokeGateway"
        ]

    def test_an_action_aws_does_not_have(self, monkeypatch: pytest.MonkeyPatch) -> None:
        item = capabilities.capability("browser.drive")
        need = Requirement((f"{AC}:InvokeBrowser",))
        _replaced(monkeypatch, item.id, **self._with_need(item, need))
        assert any("InvokeBrowser" in p for p in capabilities.check_catalog())
        assert validators.check_iam_actions(capabilities.all_actions())

    def test_an_action_on_a_resource_type_it_does_not_apply_to(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        item = capabilities.capability("memory.read")
        need = Requirement((f"{AC}:InvokeGateway",))
        _replaced(monkeypatch, item.id, **self._with_need(item, need))
        assert capabilities.check_catalog() == [
            "memory.read: bedrock-agentcore:InvokeGateway: no action applies to "
            "bedrock-agentcore:memory"
        ]

    def test_a_scoped_action_asked_for_on_every_resource(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        item = capabilities.capability("gateway.invoke")
        need = Requirement((f"{AC}:InvokeGateway",), On.ANY_RESOURCE)
        _replaced(monkeypatch, item.id, **self._with_need(item, need))
        assert capabilities.check_catalog() == [
            "gateway.invoke: bedrock-agentcore:InvokeGateway: bedrock-agentcore:InvokeGateway "
            "takes a resource type, so it is not on *"
        ]

    def test_a_runtime_action_that_skips_the_endpoint(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        item = capabilities.capability("runtime.exec")
        need = Requirement((f"{AC}:UpdateAgentRuntime",))
        _replaced(monkeypatch, item.id, **self._with_need(item, need))
        assert (
            "runtime.exec: bedrock-agentcore:UpdateAgentRuntime: bedrock-agentcore:"
            "UpdateAgentRuntime does not apply to bedrock-agentcore:runtime-endpoint"
        ) in capabilities.check_catalog()

    def test_pass_role_claimed_for_an_action_that_names_no_role(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        item = capabilities.capability("control.tamper")
        need = dataclasses.replace(item.needs[0], with_pass_role=(f"{AC}:DeletePolicy",))
        _replaced(monkeypatch, item.id, needs=(need,))
        assert any(
            "the reference lists no iam:PassRole for bedrock-agentcore:DeletePolicy" in problem
            for problem in capabilities.check_catalog()
        )

    def test_an_assume_hop_that_gains_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _replaced(monkeypatch, "sts.assume", gains=None)
        assert capabilities.check_catalog() == [
            "sts.assume: an assume hop, and only an assume hop, gains a role"
        ]

    def test_a_dropped_fact(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _replaced(monkeypatch, "lambda.modify", facts=("research.xm.agentcore-mapping",))
        (problem,) = validators.check_citations(capabilities.citations())
        assert problem.startswith("lambda.modify: cites research.xm.agentcore-mapping, which was")

    def test_a_gate_that_does_not_fit_the_target(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _replaced(monkeypatch, "memory.read", gates=(HAS_ROLE,))
        assert capabilities.check_catalog() == [
            "memory.read: only a code interpreter or a browser may lack a role"
        ]

    def test_an_unknown_technique(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _replaced(monkeypatch, "payments.process", attack=("T9999",))
        assert capabilities.check_catalog() == [
            "payments.process: T9999 is not in threatcode.engine.mitre"
        ]

"""The capability catalog, checked against the service reference and the registry.

What each capability is meant to be is written here and not read from the
catalog, and the action sets of the published write-ups are read from the
registry's own wording, so a catalog that drifts from either fails.
"""

from __future__ import annotations

import dataclasses
import re

import pytest

from threatcode.agentcore import access, capabilities, facts, snapshots, tc_facts, validators
from threatcode.agentcore.capabilities import (
    ASSUMED,
    CAPABILITIES,
    COMMAND_ON_HARNESS_ARN,
    GATES,
    RESOURCE_POLICY,
    SCOPED_GRANT_OF_UNLISTED_ACTION,
    UPDATE_WITHOUT_PASS_ROLE,
    Capability,
    Gains,
    Gate,
    GateBasis,
    HopKind,
    On,
    Provenance,
    Requirement,
    Target,
)
from threatcode.agentcore.model import Kind
from threatcode.models import threat

AC = "bedrock-agentcore"
IAM_AUTH = Gate.TARGET_USES_IAM_INBOUND_AUTH
HAS_ROLE = Gate.TARGET_HAS_EXECUTION_ROLE
TRUSTS_SERVICE = Gate.TARGET_ROLE_TRUSTS_AGENTCORE
ADMITS = Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER

# id -> hop, gates, severity. Written here and not read from the catalog.
# assume: the caller gains a role. influence: it drives or changes another agent or
# the controls around one. access: a terminal read or write of a resource.
EXPECTED: dict[str, tuple[str, tuple[Gate, ...], str]] = {
    "runtime.invoke": ("influence", (IAM_AUTH, ADMITS), "medium"),
    "runtime.exec": ("assume", (IAM_AUTH, ADMITS), "high"),
    "interpreter.invoke": ("assume", (HAS_ROLE,), "high"),
    "browser.drive": ("assume", (HAS_ROLE,), "high"),
    "memory.read": ("access", (ADMITS,), "high"),
    "memory.write": ("influence", (ADMITS,), "high"),
    "image.pull": ("access", (ADMITS,), "medium"),
    "identity.mint_user_token": ("access", (), "high"),
    "vault.read": ("access", (), "high"),
    "gateway.invoke": ("influence", (IAM_AUTH, ADMITS), "medium"),
    "control.tamper": ("influence", (Gate.TARGET_IS_NOT_OWN, ADMITS), "high"),
    "control.self_modify": ("influence", (Gate.TARGET_IS_OWN,), "medium"),
    "iam.pass_role_create.runtime": ("assume", (TRUSTS_SERVICE,), "high"),
    "iam.pass_role_create.harness": ("assume", (TRUSTS_SERVICE,), "high"),
    "iam.pass_role_create.code_interpreter": ("assume", (TRUSTS_SERVICE,), "high"),
    "iam.pass_role_create.browser": ("assume", (TRUSTS_SERVICE,), "high"),
    "sts.assume": ("assume", (Gate.TARGET_ROLE_TRUSTS_CALLER,), "high"),
    "lambda.modify": ("assume", (), "high"),
    "secrets.read": ("access", (ADMITS,), "high"),
    "data.read": ("access", (ADMITS,), "medium"),
    "data.write": ("access", (ADMITS,), "medium"),
    "payments.process": ("access", (), "high"),
}
PASS_ROLE_MEMBERS = (
    "iam.pass_role_create.runtime",
    "iam.pass_role_create.harness",
    "iam.pass_role_create.code_interpreter",
    "iam.pass_role_create.browser",
)
# The five actions the catalog names for which the service reference lists no resource
# type and AWS's own policies name ARNs
UNLISTED = (
    "CreateAgentRuntime",
    "CreateHarness",
    "CreateCodeInterpreter",
    "CreateBrowser",
    "ConnectBrowserAutomationStream",
)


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

    def test_every_capability_gate_and_open_point_cites_verified_facts(self) -> None:
        cited = capabilities.citations()
        assert validators.check_citations(cited) == []
        names = [item.name for item in cited]
        assert names[: len(CAPABILITIES)] == [item.id for item in CAPABILITIES]
        assert [n for n in names if n.startswith("assumption ")] == [
            f"assumption {item.id}" for item in ASSUMED
        ]
        gates_with_facts = [gate for gate, info in GATES.items() if info.facts]
        exceptions = [item for item in capabilities.FURTHER_ACTIONS if not item.second]
        assert [n for n in names if n.startswith("further action ")] == [
            f"further action {item.further} of {item.action}" for item in exceptions
        ]
        assert len(names) == (
            len(CAPABILITIES) + len(ASSUMED) + len(gates_with_facts) + len(exceptions)
        )
        assert len(gates_with_facts) == 5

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
            *PASS_ROLE_MEMBERS,
            "sts.assume",
        }
        assert {k for k, v in gained.items() if v is Gains.TARGET_EXECUTION_ROLE} == {
            "runtime.exec",
            "interpreter.invoke",
            "browser.drive",
            "lambda.modify",
        }

    def test_only_what_the_live_lab_performed_is_live_proven(self) -> None:
        """Run r2e performed these five and no other capability; each of them is written
        here from the transcripts, not read from the catalog."""
        performed = {
            "runtime.invoke",
            "image.pull",
            "interpreter.invoke",
            "runtime.exec",
            "iam.pass_role_create.code_interpreter",
        }

        proven = {item.id for item in CAPABILITIES if item.provenance is Provenance.LIVE_PROVEN}
        assert proven == performed
        assert {item.provenance for item in CAPABILITIES if item.id not in performed} == {
            Provenance.DOCS_DERIVED
        }
        assert {member.value for member in Provenance} == {"live-proven", "docs-derived"}

    def test_the_module_docstring_says_whose_role_the_live_runs_printed(self) -> None:
        described = " ".join((capabilities.__doc__ or "").split())
        assert (
            "inside a code interpreter session the identity printed was the interpreter's role, "
            "and in the pass-role proof the passed role, and neither is the agents' role."
        ) in described

    def test_the_other_members_of_the_pass_role_family_stay_docs_derived(self) -> None:
        by_id = {item.id: item.provenance for item in capabilities.members("iam.pass_role_create")}

        assert by_id == {
            "iam.pass_role_create.runtime": Provenance.DOCS_DERIVED,
            "iam.pass_role_create.harness": Provenance.DOCS_DERIVED,
            "iam.pass_role_create.code_interpreter": Provenance.LIVE_PROVEN,
            "iam.pass_role_create.browser": Provenance.DOCS_DERIVED,
        }

    def test_lookups(self) -> None:
        assert capabilities.capability("runtime.exec").id == "runtime.exec"
        with pytest.raises(KeyError):
            capabilities.capability("runtime.destroy")
        named = {item.id for item in capabilities.capabilities_naming("IAM:passrole")}
        assert named == {"control.tamper", "control.self_modify", *PASS_ROLE_MEMBERS}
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
        # so on a harness the hop is conditional, tagged with the fact that supports it
        assert runtime.assumed is None
        assert harness.assumed is COMMAND_ON_HARNESS_ARN
        assert harness.assumed.id == "command-on-harness-arn"
        assert "research.beyondtrust.existing-resource-permissions" in harness.assumed.facts
        assert item.assumptions == (COMMAND_ON_HARNESS_ARN,)
        assert capabilities.actions_on(need, harness) == need.any_of
        assert capabilities.actions_on(need, runtime) == need.any_of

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
        assert [(_names(n), n.on, n.unlisted) for n in browser.needs] == [
            (("StartBrowserSession",), On.TARGET, None),
            (("ConnectBrowserAutomationStream",), On.TARGET, SCOPED_GRANT_OF_UNLISTED_ACTION),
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
            ("CreateAgentRuntime", On.NEW_RESOURCE, (f"{AC}:runtime",)),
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
        """Read from the fact's checks, which the validators hold to the service reference.

        The data-plane actions the fact checks as no writes are the reads; the two list
        actions among them return identifiers, not content, and are not counted (review
        Q2, finding 3: the claim once said that they read memory content).
        """
        fact = facts.fact("iam.agentcore.memory-actions")
        annotated = {
            str(check.get("action")).split(":", 1)[1]: tuple(check.get("annotations") or ())
            for check in fact.checks
            if check.kind == "iam-action"
        }
        reads = [
            name
            for name, marks in annotated.items()
            if "IsDataPlane" in marks and "IsWrite" not in marks
        ]
        listed = ("ListSessions", "ListActors")
        assert set(listed) <= set(reads)
        assert "content" not in fact.claim
        counted = [name for name in reads if name not in listed]
        assert sorted(_names(capabilities.capability("memory.read").needs[0])) == sorted(counted)
        writes = set(_names(capabilities.capability("memory.write").needs[0]))
        assert {"CreateEvent", "DeleteEvent", "IngestData"} <= writes
        assert {name for name, marks in annotated.items() if "IsWrite" in marks} <= writes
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
            # without iam:PassRole the update is conditional, not absent
            assert need.without_pass_role is UPDATE_WITHOUT_PASS_ROLE
            assert "aws.policy.update-gateway-disables" in UPDATE_WITHOUT_PASS_ROLE.facts
            assert any("is therefore conditional, not absent" in c for c in item.caveats)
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
        (tamper_need,) = tamper.needs
        (own_need,) = own.needs
        assert own_need.with_pass_role == tamper_need.with_pass_role
        assert own_need.without_pass_role is tamper_need.without_pass_role

    def test_deleting_a_memory_tampers_but_is_no_self_modification(self) -> None:
        # deleting the agent's own memory removes no control around the agent, which is
        # what control.self_modify says it does; on another agent's memory it is tamper
        tamper = capabilities.capability("control.tamper")
        own = capabilities.capability("control.self_modify")
        (tamper_need,) = tamper.needs
        (own_need,) = own.needs
        assert f"{AC}:DeleteMemory" in tamper_need.any_of
        assert "delete a memory" in tamper.summary
        assert f"{AC}:DeleteMemory" not in own_need.any_of
        assert "memory" not in own.summary
        assert set(tamper_need.any_of) - set(own_need.any_of) == {f"{AC}:DeleteMemory"}
        assert any("DeleteMemory is not counted here" in c for c in own.caveats)
        # no other action it counts applies to a memory, so a memory is no target of it
        assert [t.kind for t in tamper.targets if t not in own.targets] == [Kind.MEMORY]
        for action in own_need.any_of:
            entry = snapshots.iam_action(action) or pytest.fail(action)
            assert "memory" not in entry.resource_types, action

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
            assert (info.basis is GateBasis.FACT) == (info.fact is not None), gate
            if info.fact is None:
                assert info.value is None, gate
                continue
            entry = tc_facts.fact(info.fact)
            assert any(info.value is held for held in entry.stored_values), gate
            for item in CAPABILITIES:
                if gate in item.gates:
                    kinds = {target.kind for target in item.targets}
                    assert kinds <= set(entry.kinds), (gate, item.id)
        assert GATES[IAM_AUTH].fact == "inbound_auth" and GATES[IAM_AUTH].value == "aws_iam"
        # the value is the one stored under _tc: a boolean, not the text "true"
        assert GATES[HAS_ROLE].fact == "has_execution_role" and GATES[HAS_ROLE].value is True
        assert {gate: info.basis for gate, info in GATES.items()} == {
            IAM_AUTH: GateBasis.FACT,
            HAS_ROLE: GateBasis.FACT,
            TRUSTS_SERVICE: GateBasis.TRUST_POLICY,
            Gate.TARGET_ROLE_TRUSTS_CALLER: GateBasis.TRUST_POLICY,
            ADMITS: GateBasis.RESOURCE_POLICY,
            Gate.TARGET_IS_NOT_OWN: GateBasis.OWNERSHIP,
            Gate.TARGET_IS_OWN: GateBasis.OWNERSHIP,
        }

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
        assert (
            "memory.read: bedrock-agentcore:InvokeGateway: no action applies to "
            "bedrock-agentcore:memory"
        ) in capabilities.check_catalog()

    def test_a_scoped_action_asked_for_on_every_resource(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        item = capabilities.capability("gateway.invoke")
        need = Requirement((f"{AC}:InvokeGateway",), On.ANY_RESOURCE)
        _replaced(monkeypatch, item.id, **self._with_need(item, need))
        assert (
            "gateway.invoke: bedrock-agentcore:InvokeGateway: bedrock-agentcore:InvokeGateway "
            "takes a resource type, so it is not on *"
        ) in capabilities.check_catalog()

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

    @pytest.mark.parametrize("capability_id", ["memory.read", "runtime.invoke"])
    def test_a_hop_that_is_no_assume_hop_and_gains_a_role(
        self, monkeypatch: pytest.MonkeyPatch, capability_id: str
    ) -> None:
        _replaced(monkeypatch, capability_id, gains=Gains.TARGET_ROLE)
        assert capabilities.check_catalog() == [
            f"{capability_id}: an assume hop, and only an assume hop, gains a role"
        ]

    def test_a_dropped_fact(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _replaced(monkeypatch, "lambda.modify", facts=("research.xm.agentcore-mapping",))
        (problem,) = validators.check_citations(capabilities.citations())
        assert problem.startswith("lambda.modify: cites research.xm.agentcore-mapping, which was")

    def test_a_gate_that_does_not_fit_the_target(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _replaced(monkeypatch, "memory.read", gates=(HAS_ROLE, ADMITS))
        assert capabilities.check_catalog() == [
            "memory.read: only a code interpreter or a browser may lack a role"
        ]

    def test_an_unknown_technique(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _replaced(monkeypatch, "payments.process", attack=("T9999",))
        assert capabilities.check_catalog() == [
            "payments.process: T9999 is not in threatcode.engine.mitre"
        ]


# ---------------------------------------------------------------------------
# Actions for which the service reference lists no resource type (finding B2)
# ---------------------------------------------------------------------------


def _unlisted_requirements() -> list[tuple[str, Requirement]]:
    return [
        (item.id, need) for item in CAPABILITIES for need in item.needs if need.unlisted is not None
    ]


class TestActionsWithoutAResourceType:
    def test_the_reference_lists_no_resource_type_for_them(self) -> None:
        for name in UNLISTED:
            entry = snapshots.iam_action(f"{AC}:{name}")
            assert entry is not None and entry.resource_types == (), name
        token = snapshots.iam_action("ecr:GetAuthorizationToken")
        assert token is not None and token.resource_types == ()

    def test_a_scoped_grant_of_one_is_conditional_and_a_grant_on_star_definite(self) -> None:
        """Not "only * scopes it": AWS's own policies name ARNs for these actions."""
        found = _unlisted_requirements()
        assert {name for _, need in found for name in _names(need)} == set(UNLISTED)
        for capability_id, need in found:
            assert need.unlisted is SCOPED_GRANT_OF_UNLISTED_ACTION, capability_id
            # asked for where the action acts, so that a scoped statement can be tested
            assert need.on in (On.TARGET, On.NEW_RESOURCE), capability_id
        open_point = SCOPED_GRANT_OF_UNLISTED_ACTION
        assert open_point.id == "unlisted-action-scoped-grant"
        assert open_point.facts == (
            "iam.actions.no-resource-type",
            "aws.policies.scope-unlisted-actions",
        )
        assert open_point.either == ("iam.agentcore.unlisted-action-scoped-grant",)
        described = " ".join((capabilities.__doc__ or "").split())
        assert "a statement on ``*`` grants it for certain" in described
        assert "never definite, and never absent" in described

    def test_where_each_is_asked_for(self) -> None:
        shape = {
            (capability_id, _names(need)[0]): (need.on, need.resource_types)
            for capability_id, need in _unlisted_requirements()
        }
        new = On.NEW_RESOURCE
        assert shape == {
            ("browser.drive", "ConnectBrowserAutomationStream"): (On.TARGET, ()),
            ("iam.pass_role_create.runtime", "CreateAgentRuntime"): (new, (f"{AC}:runtime",)),
            ("iam.pass_role_create.harness", "CreateHarness"): (new, (f"{AC}:harness",)),
            ("iam.pass_role_create.harness", "CreateAgentRuntime"): (new, (f"{AC}:runtime",)),
            ("iam.pass_role_create.code_interpreter", "CreateCodeInterpreter"): (
                new,
                (f"{AC}:code-interpreter-custom",),
            ),
            ("iam.pass_role_create.browser", "CreateBrowser"): (new, (f"{AC}:browser-custom",)),
            ("iam.pass_role_create.browser", "ConnectBrowserAutomationStream"): (
                new,
                (f"{AC}:browser-custom",),
            ),
        }

    def test_the_registry_token_is_the_one_action_that_stays_on_star_alone(self) -> None:
        """Nothing AWS publishes scopes it, so IAM's rule stands: no assumption."""
        on_any = [
            (item.id, need.any_of)
            for item in CAPABILITIES
            for need in item.needs
            if need.on is On.ANY_RESOURCE
        ]
        assert on_any == [("image.pull", ("ecr:GetAuthorizationToken",))]
        (need,) = [
            n for n in capabilities.capability("image.pull").needs if n.on is On.ANY_RESOURCE
        ]
        assert need.unlisted is None
        assert facts.is_verified("iam.actions.no-resource-type")

    def test_every_capability_that_rests_on_the_open_point_says_so(self) -> None:
        resting = {
            item.id for item in CAPABILITIES if SCOPED_GRANT_OF_UNLISTED_ACTION in item.assumptions
        }
        assert resting == {"browser.drive", *PASS_ROLE_MEMBERS}
        for capability_id in resting:
            caveats = " ".join(capabilities.capability(capability_id).caveats)
            assert "SCOPED_GRANT_OF_UNLISTED_ACTION" in caveats, capability_id

    def test_an_unlisted_action_must_say_what_a_scoped_grant_counts_as(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        item = capabilities.capability("browser.drive")
        plain = Requirement((f"{AC}:ConnectBrowserAutomationStream",))
        _replaced(monkeypatch, item.id, needs=(item.needs[0], plain))
        problems = capabilities.check_catalog()
        assert any("takes no resource type; say what a scoped grant" in p for p in problems)

    def test_a_listed_action_cannot_be_called_unlisted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        item = capabilities.capability("gateway.invoke")
        need = Requirement((f"{AC}:InvokeGateway",), unlisted=SCOPED_GRANT_OF_UNLISTED_ACTION)
        _replaced(monkeypatch, item.id, needs=(need,))
        assert any(
            "takes a resource type, so it is not an unlisted action" in p
            for p in capabilities.check_catalog()
        )

    def test_the_browser_example_arn_form_is_a_stated_limit(self) -> None:
        caveats = " ".join(capabilities.capability("browser.drive").caveats)
        assert "browser/*" in caveats and "browser-custom/" in caveats
        (target,) = capabilities.capability("browser.drive").targets
        assert target.arn_formats == (
            "arn:${Partition}:bedrock-agentcore:${Region}:${Account}:browser-custom/${BrowserId}",
        )


# ---------------------------------------------------------------------------
# The resource policy of the target (finding M4)
# ---------------------------------------------------------------------------


class TestTheResourcePolicyGate:
    def test_which_capabilities_a_resource_policy_can_decide(self) -> None:
        gated = {item.id for item in CAPABILITIES if ADMITS in item.gates}
        assert gated == {
            "runtime.invoke",
            "runtime.exec",
            "gateway.invoke",
            "memory.read",
            "memory.write",
            "control.tamper",
            # control.self_modify counts no action a resource policy governs
            # A bucket, a secret, a repository and a table carry a resource policy too
            "image.pull",
            "secrets.read",
            "data.read",
            "data.write",
        }

    def test_where_the_policy_is_and_what_it_is_evaluated_with(self) -> None:
        policy = RESOURCE_POLICY
        assert policy.resource_types == (
            f"{AC}:runtime",
            f"{AC}:runtime-endpoint",
            f"{AC}:gateway",
            f"{AC}:memory",
        )
        assert policy.kind is Kind.RESOURCE_POLICY
        assert policy.attached_by == "attached_to"
        assert tc_facts.fact("attached_to").kinds == (Kind.RESOURCE_POLICY,)
        assert set(policy.document) == {
            ("cloudformation", "AWS::BedrockAgentCore::ResourcePolicy", "Policy"),
            ("terraform", "aws_bedrockagentcore_resource_policy", "policy"),
        }
        text = " ".join((capabilities.ResourcePolicy.__doc__ or "").split())
        assert "threatcode.iam.decide(policies, action, arn, resource_policy=document)" in text
        assert "``threatcode.iam.match_arn``" in text
        assert "not decided, so the hop is conditional" in text
        assert GATES[ADMITS].basis is GateBasis.RESOURCE_POLICY
        assert (
            GATES[ADMITS].facts
            == policy.facts
            == (
                "aws.resource-policy.supported-resources",
                "aws.resource-policy.evaluation",
                "aws.resource-policy.caller-pin",
            )
        )

    def test_the_caller_pin_is_the_deny_aws_documents(self) -> None:
        policy = RESOURCE_POLICY
        assert policy.caller_pin_key == "aws:PrincipalArn"
        assert policy.caller_pin_operators == (
            "arnnotequals",
            "arnnotlike",
            "stringnotequals",
            "stringnotlike",
        )

    def test_the_documented_policy_is_decided_with_the_iam_package_and_the_pin(self) -> None:
        """The reference evaluation of the gate, on the policy AWS documents.

        The evaluator alone reads a Deny with a condition as "may apply", for the role
        the policy lets in and for every other role alike. The caller pin of the
        catalog, read with the IAM package's own types, tells the two apart.
        """
        from threatcode import iam

        runtime = "arn:aws:bedrock-agentcore:us-west-2:111122223333:runtime/support-Ab12Cd34Ef"
        gateway_role = "arn:aws:iam::111122223333:role/MyGatewayExecutionRole"
        other_role = "arn:aws:iam::111122223333:role/OtherAgentRole"
        action = f"{AC}:InvokeAgentRuntime"
        document = iam.parse_policy(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AllowOnlyGatewayRole",
                        "Effect": "Allow",
                        "Principal": {"AWS": gateway_role},
                        "Action": action,
                        "Resource": runtime,
                    },
                    {
                        "Sid": "DenyOtherPrincipals",
                        "Effect": "Deny",
                        "Principal": {"AWS": "*"},
                        "Action": action,
                        "Resource": runtime,
                        "Condition": {"ArnNotEquals": {"aws:PrincipalArn": gateway_role}},
                    },
                ],
            }
        )
        identity = iam.parse_policy(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
            }
        )

        def decided(role: str) -> iam.Certainty | None:
            caller = iam.RoleCaller(iam.PolicyValue.known(role))
            policies = iam.PolicySet(identity=(identity,), caller=caller)
            return iam.decide(policies, action, runtime, resource_policy=document).certainty

        # without the resource policy both roles reach the runtime for certain ...
        for role in (gateway_role, other_role):
            caller = iam.RoleCaller(iam.PolicyValue.known(role))
            policies = iam.PolicySet(identity=(identity,), caller=caller)
            assert iam.decide(policies, action, runtime).certainty is iam.Certainty.DEFINITE
        # ... and with it the evaluator cannot tell them apart
        assert decided(gateway_role) is iam.Certainty.CONDITIONAL
        assert decided(other_role) is iam.Certainty.CONDITIONAL

        def pinned_out(role: str) -> iam.Tri:
            """Whether a caller pin of the document denies the role: the catalog's rule."""
            answer = iam.Tri.NO
            for statement in document.statements:
                if statement.effect is not iam.Effect.DENY or len(statement.conditions) != 1:
                    continue
                (clause,) = statement.conditions
                if (
                    clause.base_operator not in RESOURCE_POLICY.caller_pin_operators
                    or clause.key.lower() != RESOURCE_POLICY.caller_pin_key.lower()
                    or statement.condition_unresolved
                ):
                    continue
                matches = [iam.match_arn(value, role) for value in clause.values]
                if iam.Tri.YES in matches:
                    continue  # the role is the one the pin lets in
                answer = iam.Tri.MAYBE if iam.Tri.MAYBE in matches else iam.Tri.YES
            return answer

        assert pinned_out(other_role) is iam.Tri.YES  # the gate is closed
        assert pinned_out(gateway_role) is iam.Tri.NO  # the pin has no effect on it

    def test_the_governed_actions_are_the_ones_aws_lists(self) -> None:
        governed = set(RESOURCE_POLICY.governed_actions)
        assert len(governed) == len(RESOURCE_POLICY.governed_actions) == 27
        for action in governed:
            assert snapshots.is_known_action(action), action
        for name in (
            "InvokeAgentRuntime",
            "InvokeAgentRuntimeCommand",
            "InvokeGateway",
            "ListEvents",
        ):
            assert f"{AC}:{name}" in governed
        # control-plane updates are not among them, the deletion of a memory is
        assert f"{AC}:UpdateGateway" not in governed
        assert f"{AC}:DeleteMemory" in governed

    def test_a_capability_that_loses_the_gate_is_caught(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _replaced(monkeypatch, "runtime.invoke", gates=(IAM_AUTH,))
        assert capabilities.check_catalog() == [
            "runtime.invoke: the resource policy gate goes with, and only with, an action a "
            "resource policy governs on a target that can carry one"
        ]

    def test_a_capability_no_resource_policy_can_decide_does_not_carry_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _replaced(monkeypatch, "lambda.modify", gates=(ADMITS,))
        assert len(capabilities.check_catalog()) == 1
        for capability_id in (
            "interpreter.invoke",
            "browser.drive",
            "lambda.modify",
            "sts.assume",
            *PASS_ROLE_MEMBERS,
        ):
            assert ADMITS not in capabilities.capability(capability_id).gates

    def test_a_gate_value_that_is_not_the_stored_one_is_caught(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        text_true = dataclasses.replace(GATES[HAS_ROLE], value="true")
        monkeypatch.setattr(capabilities, "GATES", {**GATES, HAS_ROLE: text_true})
        assert capabilities.check_catalog() == [
            "gate target_has_execution_role: 'true' is not a value _tc.has_execution_role is "
            "stored with"
        ]

    def test_the_gate_names_are_those_of_the_access_interface(self) -> None:
        mine = {gate.name: gate.value for gate in Gate}
        for gate in access.Gate:
            assert mine[gate.name] == gate.value
        assert all(re.fullmatch(r"[a-z_]+", value) for value in mine.values())


# ---------------------------------------------------------------------------
# Hop kinds, families and what counts on a target (finding M6)
class TestTheResourcePoliciesOfOtherServices:
    """A bucket, a secret, a repository and a table carry a resource policy that can deny."""

    def test_where_each_is_written(self) -> None:
        found = {
            policy.service: {
                (holder.dialect, holder.type_name, holder.document, holder.names_target)
                for holder in policy.holders
            }
            for policy in capabilities.SERVICE_POLICIES
        }
        assert found == {
            "s3": {
                ("cloudformation", "AWS::S3::BucketPolicy", "PolicyDocument", "Bucket"),
                ("terraform", "aws_s3_bucket_policy", "policy", "bucket"),
                ("terraform", "aws_s3_bucket", "policy", ""),
            },
            "secretsmanager": {
                (
                    "cloudformation",
                    "AWS::SecretsManager::ResourcePolicy",
                    "ResourcePolicy",
                    "SecretId",
                ),
                ("terraform", "aws_secretsmanager_secret_policy", "policy", "secret_arn"),
                ("terraform", "aws_secretsmanager_secret", "policy", ""),
            },
            "ecr": {
                ("cloudformation", "AWS::ECR::Repository", "RepositoryPolicyText", ""),
                ("terraform", "aws_ecr_repository_policy", "policy", "repository"),
            },
            "dynamodb": {
                ("cloudformation", "AWS::DynamoDB::Table", "ResourcePolicy.PolicyDocument", ""),
                ("terraform", "aws_dynamodb_resource_policy", "policy", "resource_arn"),
            },
        }

    def test_every_target_of_a_service_with_resource_policies_is_covered_but_two(self) -> None:
        """A Lambda function's policy only allows; a role's trust policy has gates of its own."""
        covered = {
            target.resource_type
            for policy in capabilities.SERVICE_POLICIES
            for target in policy.targets
        }
        covered |= set(RESOURCE_POLICY.resource_types)
        targets = {target.resource_type for item in CAPABILITIES for target in item.targets}
        left = {name for name in targets - covered if not name.startswith(f"{AC}:")}
        assert left == {"lambda:function", "iam:role", "sts:role"}

    def test_the_governed_actions_are_those_the_reference_scopes_to_the_types(self) -> None:
        by_service = {policy.service: policy for policy in capabilities.SERVICE_POLICIES}
        assert "s3:GetObject" in by_service["s3"].governed_actions
        assert "s3:PutObject" in by_service["s3"].governed_actions
        assert "secretsmanager:GetSecretValue" in by_service["secretsmanager"].governed_actions
        assert "ecr:BatchGetImage" in by_service["ecr"].governed_actions
        # Asked for on any resource, so no repository policy decides it
        assert "ecr:GetAuthorizationToken" not in by_service["ecr"].governed_actions
        assert "dynamodb:GetItem" in by_service["dynamodb"].governed_actions
        for policy in capabilities.SERVICE_POLICIES:
            for action in policy.governed_actions:
                assert action.startswith(f"{policy.service}:"), action

    def test_a_read_without_the_gate_is_caught(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _replaced(monkeypatch, "data.read", gates=())
        assert capabilities.check_catalog() == [
            "data.read: the resource policy gate goes with, and only with, an action a "
            "resource policy governs on a target that can carry one"
        ]

    @pytest.mark.parametrize(
        ("change", "problem"),
        [
            ({"resource_types": ("s3:bucket",)}, "resource policy of s3: governs no s3:object"),
            ({"holders": ()}, "is written nowhere in cloudformation"),
            ({"service": "kms"}, "s3:bucket is not a resource type of the service"),
        ],
    )
    def test_a_broken_description_is_caught(
        self, monkeypatch: pytest.MonkeyPatch, change: dict[str, object], problem: str
    ) -> None:
        first, *rest = capabilities.SERVICE_POLICIES
        broken = dataclasses.replace(first, **change)
        monkeypatch.setattr(capabilities, "SERVICE_POLICIES", (broken, *rest))
        assert any(problem in found for found in capabilities.check_catalog())

    def test_a_policy_on_the_target_is_a_property_its_type_has(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        *rest, table = capabilities.SERVICE_POLICIES
        wrong = capabilities.PolicyHolder("cloudformation", "AWS::DynamoDB::Table", "Policy")
        foreign = capabilities.PolicyHolder("terraform", "aws_ecr_repository", "policy")
        broken = dataclasses.replace(table, holders=(*table.holders, wrong, foreign))
        monkeypatch.setattr(capabilities, "SERVICE_POLICIES", (*rest, broken))
        assert capabilities.check_catalog() == [
            "resource policy of dynamodb: AWS::DynamoDB::Table has no Policy",
            "resource policy of dynamodb: aws_ecr_repository declares no target of it",
        ]


# ---------------------------------------------------------------------------


class TestHopKindsAndFamilies:
    def test_the_three_hop_kinds(self) -> None:
        assert [kind.value for kind in HopKind] == ["assume", "influence", "access"]
        by_kind: dict[str, set[str]] = {kind.value: set() for kind in HopKind}
        for item in CAPABILITIES:
            by_kind[item.hop.value].add(item.id)
        assert by_kind["influence"] == {
            "runtime.invoke",
            "gateway.invoke",
            "memory.write",
            "control.tamper",
            "control.self_modify",
        }
        assert by_kind["access"] == {
            "memory.read",
            "image.pull",
            "identity.mint_user_token",
            "vault.read",
            "secrets.read",
            "data.read",
            "data.write",
            "payments.process",
        }
        assert len(by_kind["assume"]) == 9

    def test_the_values_are_those_of_the_output_model(self) -> None:
        """The output model gains ``access`` with stream ACCESS; until then it is the one
        value only the catalog has."""
        output = {kind.value for kind in threat.HopKind}
        mine = {kind.value for kind in HopKind}
        assert output <= mine
        assert mine - output <= {"access"}

    def test_the_fixtures_name_hops_the_way_the_catalog_classifies_them(self) -> None:
        """Every capability id and hop kind of an intent file is one of the catalog."""
        import json
        from pathlib import Path

        root = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"
        seen: set[tuple[str, str]] = set()
        ids: set[str] = set()

        def walk(node: object) -> None:
            if isinstance(node, dict):
                named = node.get("capability")
                if isinstance(named, str):
                    ids.add(named)
                    if isinstance(node.get("kind"), str):
                        seen.add((named, node["kind"]))
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)

        intents = sorted(root.glob("*/intent.json"))
        assert len(intents) >= 16
        for intent in intents:
            walk(json.loads(intent.read_text(encoding="utf-8")))
        assert ids and ids <= capabilities.known_ids(), ids - capabilities.known_ids()
        for capability_id, kind in sorted(seen):
            kinds = {item.hop.value for item in capabilities.resolve(capability_id)}
            assert kinds == {kind}, (capability_id, kind)

    def test_the_pass_role_family_and_its_members(self) -> None:
        assert capabilities.PASS_ROLE_CREATE == "iam.pass_role_create"
        assert capabilities.families() == ("iam.pass_role_create",)
        family = capabilities.members("iam.pass_role_create")
        assert tuple(item.id for item in family) == PASS_ROLE_MEMBERS
        for item in family:
            assert item.family == item.family_id == "iam.pass_role_create"
        assert capabilities.resolve("iam.pass_role_create") == family
        assert capabilities.resolve("iam.pass_role_create.browser") == (family[3],)
        assert capabilities.resolve("memory.read") == (capabilities.capability("memory.read"),)
        # a family is not a capability, and an unknown id is neither
        with pytest.raises(KeyError):
            capabilities.capability("iam.pass_role_create")
        with pytest.raises(KeyError):
            capabilities.resolve("iam.pass_role")
        assert capabilities.members("runtime") == ()
        alone = capabilities.capability("runtime.exec")
        assert alone.family == "" and alone.family_id == "runtime.exec"
        assert capabilities.known_ids() == {*EXPECTED, "iam.pass_role_create"}

    def test_a_family_that_is_a_capability_id_is_caught(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _replaced(monkeypatch, "memory.write", family="memory.read")
        assert capabilities.check_catalog() == [
            "memory.write: a family is no capability's id and is the start of its members' ids"
        ]

    def test_invoking_the_new_runtime_is_not_counted_in_place_of_the_command(self) -> None:
        """The write-up's table lists the command action; nothing read lists the invoke."""
        item = capabilities.capability("iam.pass_role_create.runtime")
        assert item.needs[-1].any_of == (
            f"{AC}:InvokeAgentRuntimeCommand",
            f"{AC}:InvokeAgentRuntimeCommandShell",
        )
        assert any("InvokeAgentRuntime is not counted in its place" in c for c in item.caveats)


class TestWhatCountsOnATarget:
    def test_create_policy_is_a_way_to_tamper_with_an_engine(self) -> None:
        tamper = capabilities.capability("control.tamper")
        (need,) = tamper.needs
        assert f"{AC}:CreatePolicy" in need.any_of
        operation = snapshots.iam_operation(AC, "CreatePolicy")
        assert operation is not None
        assert operation.action_names == (f"{AC}:CreatePolicy",)
        entry = snapshots.iam_action(f"{AC}:CreatePolicy")
        assert entry is not None and entry.resource_types == ("policy-engine",)

    def test_the_actions_that_count_on_each_tamper_target(self) -> None:
        tamper = capabilities.capability("control.tamper")
        (need,) = tamper.needs
        counted = {
            target.resource_type.split(":")[1]: [
                action.split(":")[1] for action in capabilities.actions_on(need, target)
            ]
            for target in tamper.targets
        }
        assert counted == {
            "runtime": ["UpdateAgentRuntime", "PutResourcePolicy"],
            "gateway": [
                "UpdateGateway",
                "CreateGatewayTarget",
                "UpdateGatewayTarget",
                "PutResourcePolicy",
            ],
            # UpdatePolicy and DeletePolicy list the engine too, and act on a policy
            "policy-engine": ["UpdatePolicyEngine", "CreatePolicy"],
            "policy": ["UpdatePolicy", "DeletePolicy"],
            "memory": ["DeleteMemory"],
        }
        for name in ("UpdatePolicy", "DeletePolicy"):
            entry = snapshots.iam_action(f"{AC}:{name}")
            assert entry is not None and entry.resource_types == ("policy", "policy-engine")

    def test_every_requirement_counts_at_least_one_action_on_every_target(self) -> None:
        for item in CAPABILITIES:
            for need in item.needs:
                for target in item.targets:
                    counted = capabilities.actions_on(need, target)
                    assert counted, (item.id, need.any_of, target.resource_type)
                    assert set(counted) <= set(need.any_of)
                    if need.on is not On.TARGET:
                        assert counted == need.any_of

    def test_only_names_actions_the_capability_has_and_the_target_takes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        tamper = capabilities.capability("control.tamper")
        engine = next(t for t in tamper.targets if t.resource_type.endswith(":policy-engine"))
        others = tuple(t for t in tamper.targets if t is not engine)
        stray = dataclasses.replace(engine, only=(f"{AC}:DeleteMemory",))
        _replaced(monkeypatch, tamper.id, targets=(*others, stray))
        problems = capabilities.check_catalog()
        assert any(
            "only names bedrock-agentcore:DeleteMemory, which does not apply" in p for p in problems
        )
        assert any("no action counts on bedrock-agentcore:policy-engine" in p for p in problems)

    def test_a_target_the_reference_lists_needs_no_assumption(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        item = capabilities.capability("runtime.exec")
        runtime, harness = item.targets
        assumed = dataclasses.replace(runtime, assumed=COMMAND_ON_HARNESS_ARN, caveat="said")
        _replaced(monkeypatch, item.id, targets=(assumed, harness))
        assert any("so the target needs no assumption" in p for p in capabilities.check_catalog())

    def test_a_harness_without_its_assumption_is_caught(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Definite reach on a harness is what the review found unsupported."""
        item = capabilities.capability("runtime.exec")
        runtime, harness = item.targets
        definite = dataclasses.replace(harness, assumed=None)
        _replaced(monkeypatch, item.id, targets=(runtime, definite))
        assert any(
            "no action applies to bedrock-agentcore:harness" in p
            for p in capabilities.check_catalog()
        )

    def test_the_open_points_are_three_and_one_per_second_permission_and_deny_only(
        self,
    ) -> None:
        seconds = dict.fromkeys(
            item.further for item in capabilities.FURTHER_ACTIONS if item.second
        )
        denied = dict.fromkeys(
            item.further
            for item in capabilities.FURTHER_ACTIONS
            if item.kind is capabilities.FurtherKind.DENY_ONLY
        )
        assert [item.id for item in ASSUMED] == [
            "unlisted-action-scoped-grant",
            "command-on-harness-arn",
            "update-without-pass-role",
            *(f"call-without-{further.replace(':', '-').lower()}" for further in seconds),
            *(f"no-deny-of-{further.replace(':', '-').lower()}" for further in denied),
            "versioned-bucket-s3-deleteobjectversion",
        ]
        for item in ASSUMED:
            assert item.text.endswith(".") and item.facts
            for fact_id in item.facts:
                assert facts.is_verified(fact_id), (item.id, fact_id)
        used = {a for item in CAPABILITIES for a in item.assumptions}
        assert used == set(ASSUMED)
        assert isinstance(capabilities.capability("runtime.exec").targets[1], Target)

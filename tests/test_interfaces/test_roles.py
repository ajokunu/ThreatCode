"""The interface of role assembly: reference names, the pseudo parameter table, the model.

What is implemented in ``threatcode.iam.roles`` is tested here. What stream ROLES
implements is listed in ``test_stubs.py`` until it lands.
"""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from threatcode import iam
from threatcode.iam.policy import Known, OpaquePolicy, Policy, PolicyValue, Unresolved
from threatcode.iam.roles import (
    ACCOUNT_REFERENCE,
    ARN,
    ID,
    NAME,
    OBJECT,
    PARTITION_REFERENCE,
    PSEUDO_PARAMETERS,
    REF,
    REGION_REFERENCE,
    AttributeShape,
    BoundResource,
    RoleAssembly,
    RoleModel,
    RolePolicy,
    UnresolvedRole,
    import_reference,
    node_attribute_segment,
    node_reference,
    parameter_reference,
    parameter_segment,
    policy_label,
    pseudo_parameter_segment,
    pseudo_reference,
    split_node_reference,
    written_attribute,
)
from threatcode.models.report import NotEvaluable, NotEvaluableKind, NotEvaluableReason
from threatcode.models.threat import (
    AssumptionKind,
    PathAssumption,
    PolicyProvenance,
    ReachCertainty,
)

CANONICAL = [ARN, ID, NAME, REF, OBJECT]
ARN_SHAPE = AttributeShape(ARN, literal=True, colons=5)
ID_SHAPE = AttributeShape(ID, literal=True, colons=0)

RECOVERED = PathAssumption(
    AssumptionKind.RECOVERED_DOCUMENT,
    "data.aws_iam_policy_document.agent",
    "The policy is rebuilt from the data source and taken to be assigned unchanged.",
)
COMPUTED = PathAssumption(
    AssumptionKind.COMPUTED_READ,
    "aws_iam_role.agent",
    "The value is taken to be the ARN of the role it reads.",
)


def arn_of(address: str) -> PolicyValue:
    return PolicyValue((node_attribute_segment(address, ARN_SHAPE),))


def document(label: str, resource: object = "*", action: str = "s3:GetObject") -> Policy:
    return iam.parse_policy(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": action, "Resource": [resource]}],
        },
        source=label,
    )


def rendered(label: str, resource: object = "*", action: str = "s3:GetObject") -> RolePolicy:
    return RolePolicy(label, PolicyProvenance.RENDERED, document(label, resource, action))


def trust_policy(role: str = "Role") -> RolePolicy:
    label = policy_label(role, ("AssumeRolePolicyDocument",))
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }
    parsed = iam.parse_policy({"Version": "2012-10-17", "Statement": [statement]}, source=label)
    return RolePolicy(label, PolicyProvenance.RENDERED, parsed, role, ("AssumeRolePolicyDocument",))


def role(address: str = "Role", **overrides: Any) -> RoleModel:
    values: dict[str, Any] = {
        "address": address,
        "name": address,
        "arn": arn_of(address),
        "trust": trust_policy(address),
    }
    values.update(overrides)
    return RoleModel(**values)


def gap(address: str, reason: NotEvaluableReason, detail: str = "") -> NotEvaluable:
    return NotEvaluable(address, NotEvaluableKind.ROLE, reason, detail)


class TestReferenceNames:
    @pytest.mark.parametrize(
        ("address", "attribute", "name"),
        [
            ("RuntimeA", ARN, "node:RuntimeA#arn"),
            ("RuntimeA", ID, "node:RuntimeA#id"),
            ("Role", NAME, "node:Role#name"),
            ("Runtime", REF, "node:Runtime#ref"),
            ("aws_iam_role.agent", OBJECT, "node:aws_iam_role.agent#object"),
            (
                'module.a.aws_iam_role.agent["billing"]',
                ARN,
                'node:module.a.aws_iam_role.agent["billing"]#arn',
            ),
            ("Parameter", written_attribute("Value"), "node:Parameter#attr:Value"),
        ],
    )
    def test_a_node_attribute_has_one_readable_name(
        self, address: str, attribute: str, name: str
    ) -> None:
        assert node_reference(address, attribute) == name
        assert split_node_reference(name) == (address, attribute)

    def test_an_attribute_as_written_is_never_a_canonical_one(self) -> None:
        for canonical in CANONICAL:
            assert written_attribute(canonical) != canonical
            assert node_reference("X", written_attribute(canonical)) != node_reference(
                "X", canonical
            )

    @pytest.mark.parametrize("attribute", ["Arn", "", "AgentRuntimeArn", "arn ", "attr"])
    def test_an_attribute_that_is_neither_canonical_nor_marked_as_written_is_refused(
        self, attribute: str
    ) -> None:
        with pytest.raises(ValueError, match="written_attribute"):
            node_reference("X", attribute)

    def test_a_separator_in_an_address_cannot_forge_another_reference(self) -> None:
        """A logical id is any YAML key, so it can hold the characters of a name."""
        forged = node_reference("X#attr:a", written_attribute("b"))
        honest = node_reference("X", written_attribute("a#b"))

        assert forged != honest
        assert split_node_reference(forged) == ("X#attr:a", "attr:b")
        assert split_node_reference(honest) == ("X", "attr:a#b")
        assert node_reference("X%23arn", ARN) != node_reference("X#arn", ARN)

    @given(
        address=st.text(),
        attribute=st.one_of(st.sampled_from(CANONICAL), st.text().map(written_attribute)),
    )
    def test_every_name_splits_back_into_its_parts(self, address: str, attribute: str) -> None:
        assert split_node_reference(node_reference(address, attribute)) == (address, attribute)

    @given(
        first=st.tuples(st.text(max_size=6), st.text(max_size=6)),
        second=st.tuples(st.text(max_size=6), st.text(max_size=6)),
    )
    def test_two_names_are_equal_only_for_equal_parts(
        self, first: tuple[str, str], second: tuple[str, str]
    ) -> None:
        one = node_reference(first[0], written_attribute(first[1]))
        other = node_reference(second[0], written_attribute(second[1]))

        assert (one == other) == (first == second)

    @pytest.mark.parametrize(
        "reference",
        [
            "",
            "pseudo:AWS::Region",
            "param:Environment",
            "import:SharedRoleArn",
            "node:NoSeparator",
            "node:Two#separators#here",
            "RuntimeA#arn",
            "${aws:username}",
        ],
    )
    def test_what_names_no_node_splits_to_none(self, reference: str) -> None:
        assert split_node_reference(reference) is None

    def test_the_other_kinds_of_name(self) -> None:
        assert pseudo_reference("AWS::Region") == "pseudo:AWS::Region"
        assert parameter_reference("Environment") == "param:Environment"
        assert import_reference("SharedRoleArn") == "import:SharedRoleArn"
        assert ACCOUNT_REFERENCE == "pseudo:AWS::AccountId"
        assert REGION_REFERENCE == "pseudo:AWS::Region"
        assert PARTITION_REFERENCE == "pseudo:AWS::Partition"

    def test_names_of_different_kinds_never_meet(self) -> None:
        names = {
            node_reference("AWS::Region", ARN),
            pseudo_reference("AWS::Region"),
            parameter_reference("AWS::Region"),
            import_reference("AWS::Region"),
        }

        assert len(names) == 4


class TestSegments:
    @pytest.mark.parametrize(
        ("name", "colons"),
        [
            ("AWS::AccountId", 0),
            ("AWS::Region", 0),
            ("AWS::Partition", 0),
            ("AWS::URLSuffix", 0),
            ("AWS::StackName", 0),
            ("AWS::StackId", 5),
        ],
    )
    def test_a_pseudo_parameter_aws_generates_is_literal_with_its_colon_count(
        self, name: str, colons: int
    ) -> None:
        assert pseudo_parameter_segment(name) == Unresolved(
            f"pseudo:{name}", colons, literal=True, node=False
        )

    def test_the_table_holds_exactly_the_six_parameters_that_are_text(self) -> None:
        assert sorted(PSEUDO_PARAMETERS) == [
            "AWS::AccountId",
            "AWS::Partition",
            "AWS::Region",
            "AWS::StackId",
            "AWS::StackName",
            "AWS::URLSuffix",
        ]
        with pytest.raises(TypeError):
            PSEUDO_PARAMETERS["AWS::Other"] = PSEUDO_PARAMETERS["AWS::Region"]  # type: ignore[index]

    @pytest.mark.parametrize("name", ["AWS::NotificationARNs", "AWS::NoValue", "AWS::Future"])
    def test_any_other_pseudo_parameter_promises_nothing(self, name: str) -> None:
        assert pseudo_parameter_segment(name) == Unresolved(f"pseudo:{name}", None, False, False)

    def test_a_template_parameter_is_named_and_promises_nothing(self) -> None:
        assert parameter_segment("Environment") == Unresolved(
            "param:Environment", None, literal=False, node=False
        )

    def test_a_node_attribute_carries_the_flags_of_its_shape(self) -> None:
        assert node_attribute_segment("MemoryA", ARN_SHAPE) == Unresolved(
            "node:MemoryA#arn", 5, literal=True, node=True
        )
        unknown = AttributeShape(written_attribute("Value"), literal=False, colons=None)
        assert node_attribute_segment("Parameter", unknown) == Unresolved(
            "node:Parameter#attr:Value", None, literal=False, node=True
        )


class TestTheNamesDoWhatTheyAreFor:
    """The evaluator proves a match by reference exactly when the names agree."""

    def policies(self, resource: object) -> iam.PolicySet:
        label = policy_label("Role", ("Policies", 0, "PolicyDocument"))
        return iam.PolicySet(
            identity=(document(label, resource, "bedrock-agentcore:GetMemory"),),
        )

    def test_a_grant_on_a_node_by_reference_is_definite_on_that_node(self) -> None:
        decision = iam.decide(
            self.policies(arn_of("MemoryA")), "bedrock-agentcore:GetMemory", arn_of("MemoryA")
        )

        assert decision.certainty is iam.Certainty.DEFINITE
        assert [grant.statement.policy for grant in decision.decisive] == [
            "Role#Policies.0.PolicyDocument"
        ]
        assert [str(pattern) for pattern in decision.decisive[0].matched] == ["<node:MemoryA#arn>"]

    def test_it_is_not_definite_on_another_node(self) -> None:
        decision = iam.decide(
            self.policies(arn_of("MemoryA")), "bedrock-agentcore:GetMemory", arn_of("MemoryB")
        )

        assert decision.certainty is not iam.Certainty.DEFINITE

    def test_the_scope_of_the_grant_names_the_node(self) -> None:
        scope = iam.classify_resource(arn_of("MemoryA"))

        assert split_node_reference(scope.reference) == ("MemoryA", ARN)

    def test_an_arn_spelled_out_with_pseudo_parameters_matches_a_pattern_written_the_same_way(
        self,
    ) -> None:
        prefix = (
            "arn:",
            pseudo_parameter_segment("AWS::Partition"),
            ":bedrock-agentcore:",
            pseudo_parameter_segment("AWS::Region"),
            ":",
            pseudo_parameter_segment("AWS::AccountId"),
            ":memory/",
        )
        pattern = PolicyValue.of(*prefix, "*")
        memory = PolicyValue.of(*prefix, node_attribute_segment("MemoryA", ID_SHAPE))

        decision = iam.decide(self.policies(pattern), "bedrock-agentcore:GetMemory", memory)

        assert decision.certainty is iam.Certainty.DEFINITE

    def test_a_literal_account_matches_only_under_an_assumption(self) -> None:
        pattern = "arn:aws:bedrock-agentcore:us-east-1:111122223333:memory/*"
        memory = PolicyValue.of(
            "arn:aws:bedrock-agentcore:",
            pseudo_parameter_segment("AWS::Region"),
            ":",
            pseudo_parameter_segment("AWS::AccountId"),
            ":memory/",
            node_attribute_segment("MemoryA", ID_SHAPE),
        )
        policies = self.policies(pattern)
        assumed = iam.Premises(
            assumptions=(
                iam.Assumption(ACCOUNT_REFERENCE, "111122223333"),
                iam.Assumption(REGION_REFERENCE, "us-east-1"),
            )
        )

        plain = iam.decide(policies, "bedrock-agentcore:GetMemory", memory)
        supposing = iam.decide(policies, "bedrock-agentcore:GetMemory", memory, premises=assumed)

        assert plain.certainty is iam.Certainty.UNKNOWN
        assert supposing.certainty is iam.Certainty.CONDITIONAL
        assert {entry.ref for entry in supposing.assumptions} == {
            ACCOUNT_REFERENCE,
            REGION_REFERENCE,
        }


class TestPolicyLabel:
    @pytest.mark.parametrize(
        ("holder", "attribute", "label"),
        [
            ("Role", ("Policies", 0, "PolicyDocument"), "Role#Policies.0.PolicyDocument"),
            ("Role", ("AssumeRolePolicyDocument",), "Role#AssumeRolePolicyDocument"),
            ("aws_iam_role_policy.read", ("policy",), "aws_iam_role_policy.read#policy"),
            (
                'aws_iam_role.agent["billing"]',
                ("inline_policy", 1, "policy"),
                'aws_iam_role.agent["billing"]#inline_policy.1.policy',
            ),
        ],
    )
    def test_the_label_says_where_the_document_is(
        self, holder: str, attribute: tuple[str | int, ...], label: str
    ) -> None:
        assert policy_label(holder, attribute) == label

    def test_a_separator_in_a_holder_cannot_forge_another_label(self) -> None:
        assert policy_label("A#x", ("y",)) != policy_label("A", ("x#y",))
        assert policy_label("A", ("x#y",)).count("#") == 1


class TestRolePolicy:
    def test_a_rendered_policy_can_be_definite(self) -> None:
        assert rendered("Role#Policies.0.PolicyDocument").certainty_cap is ReachCertainty.DEFINITE

    def test_a_vendored_policy_can_be_definite(self) -> None:
        arn = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
        policy = RolePolicy(arn, PolicyProvenance.VENDORED, document(arn))

        assert policy.certainty_cap is ReachCertainty.DEFINITE
        assert policy.holder == ""
        assert policy.attribute == ()

    def test_a_recovered_policy_is_conditional_at_most(self) -> None:
        label = policy_label("aws_iam_role_policy.agent", ("policy",))
        policy = RolePolicy(
            label, PolicyProvenance.RECOVERED_ASSUMED, document(label), assumptions=(RECOVERED,)
        )

        assert policy.certainty_cap is ReachCertainty.CONDITIONAL

    def test_a_recovered_policy_has_to_say_that_it_is_assumed(self) -> None:
        label = policy_label("aws_iam_role_policy.agent", ("policy",))

        with pytest.raises(ValueError, match="recovered"):
            RolePolicy(label, PolicyProvenance.RECOVERED_ASSUMED, document(label))
        with pytest.raises(ValueError, match="recovered"):
            RolePolicy(
                label, PolicyProvenance.RECOVERED_ASSUMED, document(label), assumptions=(COMPUTED,)
            )

    def test_a_rendered_policy_that_rests_on_an_assumption_is_conditional_at_most(self) -> None:
        label = "Role#Policies.0.PolicyDocument"
        policy = RolePolicy(
            label, PolicyProvenance.RENDERED, document(label), assumptions=(COMPUTED,)
        )

        assert policy.certainty_cap is ReachCertainty.CONDITIONAL

    def test_an_opaque_policy_gives_unknown_reach_only(self) -> None:
        label = "aws_iam_role_policy.computed#policy"
        policy = RolePolicy(label, PolicyProvenance.OPAQUE, OpaquePolicy("computed", label))

        assert policy.certainty_cap is ReachCertainty.UNKNOWN

    def test_the_provenance_is_opaque_exactly_when_the_document_is(self) -> None:
        label = "Role#Policies.0.PolicyDocument"

        with pytest.raises(ValueError, match="opaque exactly when"):
            RolePolicy(label, PolicyProvenance.RENDERED, OpaquePolicy("computed", label))
        with pytest.raises(ValueError, match="opaque exactly when"):
            RolePolicy(label, PolicyProvenance.OPAQUE, document(label))

    def test_the_document_carries_the_label(self) -> None:
        with pytest.raises(ValueError, match="must be equal"):
            RolePolicy("Role#Policies.0.PolicyDocument", PolicyProvenance.RENDERED, document(""))
        with pytest.raises(ValueError, match="must be equal"):
            RolePolicy("one", PolicyProvenance.OPAQUE, OpaquePolicy("computed", "another"))

    def test_a_policy_needs_a_label(self) -> None:
        with pytest.raises(ValueError, match="needs a label"):
            RolePolicy("", PolicyProvenance.RENDERED, document(""))


class TestBoundResource:
    def test_a_binding_the_input_states_is_definite(self) -> None:
        binding = BoundResource("RuntimeA", ("RoleArn",))

        assert binding.certainty is ReachCertainty.DEFINITE
        assert binding.assumptions == ()

    def test_a_binding_on_an_assumption_is_conditional(self) -> None:
        binding = BoundResource(
            "aws_bedrockagentcore_agent_runtime.agent",
            ("role_arn",),
            ReachCertainty.CONDITIONAL,
            (COMPUTED,),
        )

        assert binding.assumptions == (COMPUTED,)

    def test_a_binding_is_conditional_exactly_when_it_rests_on_an_assumption(self) -> None:
        with pytest.raises(ValueError, match="exactly when"):
            BoundResource("RuntimeA", ("RoleArn",), ReachCertainty.DEFINITE, (COMPUTED,))
        with pytest.raises(ValueError, match="exactly when"):
            BoundResource("RuntimeA", ("RoleArn",), ReachCertainty.CONDITIONAL)

    def test_an_unknown_binding_is_no_binding(self) -> None:
        with pytest.raises(ValueError, match="not a binding"):
            BoundResource("RuntimeA", ("RoleArn",), ReachCertainty.UNKNOWN)


class TestRoleModel:
    def full(self) -> RoleModel:
        inline = rendered(policy_label("Role", ("Policies", 0, "PolicyDocument")))
        vendored_arn = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
        vendored = RolePolicy(vendored_arn, PolicyProvenance.VENDORED, document(vendored_arn))
        opaque_arn = "arn:aws:iam::aws:policy/SomethingNew"
        opaque = RolePolicy(
            opaque_arn,
            PolicyProvenance.OPAQUE,
            OpaquePolicy("not in the index", opaque_arn),
        )
        boundary = rendered(policy_label("Boundary", ("PolicyDocument",)))
        return role(
            identity=(inline, vendored, opaque),
            boundary=boundary,
            managed_vendored=(vendored_arn,),
            managed_capping=(opaque_arn,),
            bound=(BoundResource("RuntimeA", ("RoleArn",)),),
            not_evaluable=(gap("Role", NotEvaluableReason.MANAGED_POLICY_UNKNOWN, opaque_arn),),
        )

    def test_every_policy_is_found_by_its_label(self) -> None:
        model = self.full()

        assert [policy.label for policy in model.policies] == [
            "Role#Policies.0.PolicyDocument",
            "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
            "arn:aws:iam::aws:policy/SomethingNew",
            "Boundary#PolicyDocument",
            "Role#AssumeRolePolicyDocument",
        ]
        for policy in model.policies:
            assert model.policy(policy.label) is policy
        assert model.policy("Other#Policies.0.PolicyDocument") is None

    def test_a_statement_the_evaluator_cites_leads_back_to_its_policy(self) -> None:
        model = self.full()

        found = iam.grants(model.policy_set(), "s3:GetObject")
        cited = {grant.statement.policy for grant in found if not grant.opaque}

        assert cited == {
            "Role#Policies.0.PolicyDocument",
            "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
        }
        assert {model.policy(label).provenance for label in cited} == {  # type: ignore[union-attr]
            PolicyProvenance.RENDERED,
            PolicyProvenance.VENDORED,
        }

    def test_the_policy_set_holds_the_identity_policies_and_the_boundary(self) -> None:
        model = self.full()

        policies = model.policy_set()

        assert policies.identity == tuple(policy.document for policy in model.identity)
        assert model.boundary is not None
        assert policies.boundary is model.boundary.document
        assert model.trust.document not in policies.identity

    def test_the_caller_is_the_role_in_the_account_of_the_deployment(self) -> None:
        policies = role().policy_set()

        assert policies.caller is not None
        assert policies.caller.arn == arn_of("Role")
        assert policies.caller.account == PolicyValue(
            (Unresolved(ACCOUNT_REFERENCE, 0, literal=True, node=False),)
        )
        assert policies.boundary is None

    def test_a_role_whose_arn_is_text_states_its_own_account(self) -> None:
        known = PolicyValue.known("arn:aws:iam::123456789012:role/agent")

        policies = role(arn=known).policy_set()

        assert policies.caller is not None
        assert policies.caller.arn.segments == (Known("arn:aws:iam::123456789012:role/agent"),)
        assert policies.caller.account is None

    def test_two_policies_cannot_share_a_label(self) -> None:
        label = policy_label("Role", ("Policies", 0, "PolicyDocument"))

        with pytest.raises(ValueError, match="two policies with the label"):
            role(identity=(rendered(label), rendered(label)))
        with pytest.raises(ValueError, match="two policies with the label"):
            role(identity=(rendered(trust_policy().label),))

    def test_a_role_lists_only_its_own_gaps(self) -> None:
        with pytest.raises(ValueError, match="a gap that is about"):
            role(not_evaluable=(gap("OtherRole", NotEvaluableReason.POLICY_OPAQUE),))
        resource_gap = NotEvaluable(
            "Role", NotEvaluableKind.RESOURCE, NotEvaluableReason.PROPERTIES_UNREADABLE
        )
        with pytest.raises(ValueError, match="a gap that is about"):
            role(not_evaluable=(resource_gap,))

    def test_a_role_is_evaluable_when_nothing_is_missing(self) -> None:
        assert role().evaluable
        assert role().reasons() == ()

    def test_a_role_with_a_gap_names_each_reason_once(self) -> None:
        model = role(
            not_evaluable=(
                gap("Role", NotEvaluableReason.POLICY_OPAQUE, "Policies.0"),
                gap("Role", NotEvaluableReason.MANAGED_POLICY_UNKNOWN, "arn:..."),
                gap("Role", NotEvaluableReason.POLICY_OPAQUE, "Policies.1"),
            )
        )

        assert not model.evaluable
        assert model.reasons() == (
            NotEvaluableReason.POLICY_OPAQUE,
            NotEvaluableReason.MANAGED_POLICY_UNKNOWN,
        )


class TestRoleAssembly:
    def assembly(self) -> RoleAssembly:
        shared = role(
            "SharedRole",
            bound=(
                BoundResource("RuntimeA", ("RoleArn",)),
                BoundResource("RuntimeB", ("RoleArn",)),
            ),
        )
        own = role("InterpreterRole", bound=(BoundResource("Interpreter", ("ExecutionRoleArn",)),))
        outside = UnresolvedRole(
            "RuntimeC",
            ("RoleArn",),
            NotEvaluableReason.ROLE_NOT_IN_INPUT,
            "arn:aws:iam::123456789012:role/elsewhere",
        )
        return RoleAssembly(roles=(own, shared), unresolved=(outside,))

    def test_a_role_is_found_by_its_address(self) -> None:
        assembly = self.assembly()

        assert assembly.get("SharedRole") is assembly.roles[1]
        assert assembly.get("RuntimeA") is None

    def test_a_resource_finds_the_role_it_runs_as(self) -> None:
        assembly = self.assembly()

        found = assembly.roles_of("RuntimeB")

        assert [(model.address, binding.attribute) for model, binding in found] == [
            ("SharedRole", ("RoleArn",))
        ]
        assert assembly.roles_of("RuntimeC") == ()
        assert assembly.roles_of("SharedRole") == ()

    def test_an_empty_assembly_knows_no_role(self) -> None:
        assert RoleAssembly().get("Role") is None
        assert RoleAssembly().roles_of("RuntimeA") == ()

    def test_roles_are_sorted_and_listed_once(self) -> None:
        with pytest.raises(ValueError, match="sorted by address"):
            RoleAssembly(roles=(role("B"), role("A")))
        with pytest.raises(ValueError, match="sorted by address"):
            RoleAssembly(roles=(role("A"), role("A")))

    def test_a_role_that_cannot_be_named_is_outside_the_input_or_unresolved(self) -> None:
        UnresolvedRole("RuntimeA", ("RoleArn",), NotEvaluableReason.ROLE_REFERENCE_UNKNOWN)
        with pytest.raises(ValueError, match="not in the input or not resolved"):
            UnresolvedRole("RuntimeA", ("RoleArn",), NotEvaluableReason.POLICY_OPAQUE)


class TestReasonClasses:
    """Decision 4 of the contract: only input that was not analyzed makes a scan incomplete."""

    def test_every_reason_said_of_a_role_is_in_exactly_one_class(self) -> None:
        from threatcode.iam.roles import (
            ROLE_REASONS_INPUT_NOT_ANALYZED,
            ROLE_REASONS_OUTSIDE_THE_INPUT,
        )

        assert not ROLE_REASONS_INPUT_NOT_ANALYZED & ROLE_REASONS_OUTSIDE_THE_INPUT
        # The one reason that is only ever said of a resource
        resource_only = {NotEvaluableReason.NORMALIZATION_FAILED}
        assert (
            ROLE_REASONS_INPUT_NOT_ANALYZED | ROLE_REASONS_OUTSIDE_THE_INPUT | resource_only
        ) == set(NotEvaluableReason)

    def test_the_classes_are_those_the_exit_code_of_scan_uses(self) -> None:
        """Turns on once the stream that owns the exit code is merged."""
        from threatcode.iam.roles import (
            ROLE_REASONS_INPUT_NOT_ANALYZED,
            ROLE_REASONS_OUTSIDE_THE_INPUT,
        )
        from threatcode.scanner import fs

        outside = getattr(fs, "OUTSIDE_THE_INPUT", None)
        analyzed = getattr(fs, "INPUT_NOT_ANALYZED", None)
        if outside is None or analyzed is None:
            pytest.skip("the scanner does not classify the reasons on this branch")
        assert outside >= ROLE_REASONS_OUTSIDE_THE_INPUT
        assert analyzed >= ROLE_REASONS_INPUT_NOT_ANALYZED

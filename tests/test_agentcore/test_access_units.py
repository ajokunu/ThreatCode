"""The small functions of the access analysis: predicates, scopes, gates, entries, targets."""

from __future__ import annotations

import itertools
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope, scope_of
from tests.test_agentcore.test_access_fakes import (
    AC,
    CAPABILITIES,
    CATALOG,
    PARTITION,
    Stack,
    allow,
    catalog_of,
    document,
    node_arn,
    pattern,
    under,
)
from threatcode import iam
from threatcode.agentcore import access, access_adapters, access_iam
from threatcode.agentcore.access import (
    Elsewhere,
    EntryPoint,
    Gate,
    GrantScope,
    Target,
    TargetKind,
    analysis_premises,
    entry_points,
    gate_state,
    grant_scope,
    is_direct_finding,
    is_escalation_finding,
    is_unscoped_grant_finding,
    own_targets,
    role_is_shared,
    targets,
)
from threatcode.agentcore.access_scope import AccessScope
from threatcode.agentcore.normalize import PROBLEM_FACT, TC_KEY
from threatcode.iam import Binding
from threatcode.iam.match import Tri
from threatcode.iam.policy import Known, PolicyValue
from threatcode.iam.roles import (
    ARN,
    ID,
    NAME,
    PARTITION_REFERENCE,
    import_reference,
    parameter_segment,
)
from threatcode.ir.attributes import Resolution
from threatcode.ir.resolved import (
    Access,
    AnyInstance,
    Certainty,
    MapValue,
    NodeAttribute,
    Unfollowed,
)
from threatcode.ir.resolved import UnknownReason as Reason
from threatcode.models.report import EntryKind
from threatcode.models.threat import (
    AgentHop,
    AgentPath,
    AssumptionKind,
    GrantEvidence,
    HopKind,
    PathClass,
    PolicyProvenance,
    ReachCertainty,
    path_rule_id,
)
from threatcode.parsers.base import ParsedResource

DEFINITE = ReachCertainty.DEFINITE
CONDITIONAL = ReachCertainty.CONDITIONAL
UNKNOWN = ReachCertainty.UNKNOWN
BOOLS = (False, True)
ACTS_ON_ITS_DESTINATION = (HopKind.INFLUENCE, HopKind.ACCESS)


def evidence() -> GrantEvidence:
    return GrantEvidence("Role", "Role#Policies.0", PolicyProvenance.RENDERED, 0, "a:B", "*")


class TestTheThirdHopKind:
    def test_the_kinds_of_hop(self) -> None:
        assert [kind.value for kind in HopKind] == ["assume", "influence", "access"]

    def test_an_access_hop_ends_a_path(self) -> None:
        read = AgentHop("Runtime", "Memory", HopKind.ACCESS, "memory.read", DEFINITE, (evidence(),))

        path = AgentPath("Runtime", "Memory", "memory.read", (read,))

        assert path.to_dict()["hops"][0]["kind"] == "access"

    def test_no_hop_follows_an_access_hop(self) -> None:
        read = AgentHop("Runtime", "Memory", HopKind.ACCESS, "memory.read", DEFINITE, (evidence(),))
        more = AgentHop("Memory", "Secret", HopKind.ACCESS, "secrets.read", DEFINITE, (evidence(),))

        with pytest.raises(ValueError, match="only an assume hop"):
            AgentPath("Runtime", "Secret", "secrets.read", (read, more))

    def test_an_access_hop_ends_a_path_through_a_gained_role(self) -> None:
        gain = AgentHop(
            "Runtime", "Tool", HopKind.ASSUME, "interpreter.invoke", DEFINITE, (evidence(),)
        )
        read = AgentHop("Tool", "Secret", HopKind.ACCESS, "secrets.read", DEFINITE, (evidence(),))

        path = AgentPath("Runtime", "Secret", "secrets.read", (gain, read))

        assert [hop.kind for hop in path.hops] == [HopKind.ASSUME, HopKind.ACCESS]


class TestDirectFinding:
    def spec(
        self, own: bool, hop: HopKind, certainty: Any, scope: Any, shared: bool, into: bool
    ) -> bool:
        """The four conditions of the docstring, one per line."""
        not_own = not own
        sure_enough = certainty in (DEFINITE, CONDITIONAL)
        counts = hop in ACTS_ON_ITS_DESTINATION or (hop is HopKind.ASSUME and into)
        wide = scope is GrantScope.UNSCOPED or shared
        return not_own and sure_enough and counts and wide

    def test_the_whole_truth_table(self) -> None:
        rows = list(itertools.product(BOOLS, HopKind, ReachCertainty, GrantScope, BOOLS, BOOLS))
        true = 0
        for own, hop, certainty, scope, shared, into in rows:
            found = is_direct_finding(
                own=own, hop=hop, certainty=certainty, scope=scope, shared=shared, into_agent=into
            )
            assert found is self.spec(own, hop, certainty, scope, shared, into), (
                own,
                hop,
                certainty,
                scope,
                shared,
                into,
            )
            true += found
        # not own (1) x definite or conditional (2) x [two kinds x into (4) + assume into (1)]
        # x [unscoped x shared (2) + two other scopes shared (2)]
        assert (len(rows), true) == (216, 1 * 2 * 5 * 4)

    @pytest.mark.parametrize(
        ("change", "why"),
        [
            ({"own": True}, "the target is the entry's own"),
            ({"certainty": UNKNOWN}, "unknown reach is never a path"),
            ({"hop": HopKind.ASSUME}, "gaining a role is not a finding by itself"),
            ({"scope": GrantScope.TARGET}, "the grant was written for exactly this node"),
            ({"scope": GrantScope.UNDETERMINED}, "what the grant covers cannot be said"),
        ],
    )
    def test_each_condition_alone_takes_the_finding_away(
        self, change: dict[str, Any], why: str
    ) -> None:
        finding: dict[str, Any] = {
            "own": False,
            "hop": HopKind.ACCESS,
            "certainty": DEFINITE,
            "scope": GrantScope.UNSCOPED,
            "shared": False,
        }
        assert is_direct_finding(**finding)

        assert not is_direct_finding(**{**finding, **change}), why

    def test_a_grant_for_exactly_this_node_is_a_finding_on_a_shared_role(self) -> None:
        assert is_direct_finding(
            own=False,
            hop=HopKind.INFLUENCE,
            certainty=CONDITIONAL,
            scope=GrantScope.TARGET,
            shared=True,
        )

    def test_a_command_in_another_agent_counts_like_a_hop_that_acts_on_it(self) -> None:
        command: dict[str, Any] = {
            "own": False,
            "hop": HopKind.ASSUME,
            "certainty": DEFINITE,
            "scope": GrantScope.UNSCOPED,
            "shared": False,
        }

        assert not is_direct_finding(**command)
        assert is_direct_finding(**command, into_agent=True)
        assert not is_direct_finding(**{**command, "scope": GrantScope.TARGET}, into_agent=True)
        assert not is_direct_finding(**{**command, "own": True}, into_agent=True)


class TestEscalationFinding:
    def spec(self, own: bool, hop: HopKind, certainty: Any, without: Any, into: bool) -> bool:
        not_own = not own
        sure_enough = certainty in (DEFINITE, CONDITIONAL)
        counts = hop in ACTS_ON_ITS_DESTINATION or (hop is HopKind.ASSUME and into)
        new = without is None or without.rank < certainty.rank
        return not_own and sure_enough and counts and new

    def test_the_whole_truth_table(self) -> None:
        rows = list(
            itertools.product(BOOLS, HopKind, ReachCertainty, (None, *ReachCertainty), BOOLS)
        )
        true = 0
        for own, hop, certainty, without, into in rows:
            found = is_escalation_finding(
                own=own, hop=hop, certainty=certainty, without=without, into_agent=into
            )
            assert found is self.spec(own, hop, certainty, without, into), (
                own,
                hop,
                certainty,
                without,
                into,
            )
            true += found
        # definite beats none, unknown, conditional (3); conditional beats none, unknown (2)
        assert (len(rows), true) == (144, 1 * 5 * (3 + 2))

    def test_a_gained_role_that_adds_nothing_raises_nothing(self) -> None:
        assert not is_escalation_finding(
            own=False, hop=HopKind.ACCESS, certainty=DEFINITE, without=DEFINITE
        )
        assert not is_escalation_finding(
            own=False, hop=HopKind.ACCESS, certainty=CONDITIONAL, without=DEFINITE
        )

    def test_a_gained_role_that_makes_the_reach_surer_is_a_finding(self) -> None:
        assert is_escalation_finding(
            own=False, hop=HopKind.ACCESS, certainty=DEFINITE, without=CONDITIONAL
        )
        assert is_escalation_finding(
            own=False, hop=HopKind.INFLUENCE, certainty=CONDITIONAL, without=None
        )

    def test_gaining_one_more_role_is_no_finding_unless_it_runs_code_in_an_agent(self) -> None:
        assert not is_escalation_finding(
            own=False, hop=HopKind.ASSUME, certainty=DEFINITE, without=None
        )
        assert is_escalation_finding(
            own=False, hop=HopKind.ASSUME, certainty=DEFINITE, without=None, into_agent=True
        )


class TestUnscopedGrantFinding:
    def test_the_whole_truth_table(self) -> None:
        for certainty, scope, reached in itertools.product(ReachCertainty, GrantScope, BOOLS):
            want = reached and scope is GrantScope.UNSCOPED and certainty in (DEFINITE, CONDITIONAL)
            assert (
                is_unscoped_grant_finding(
                    certainty=certainty, scope=scope, reached_from_entry=reached
                )
                is want
            )


class TestGrantScope:
    NODE = Target("RuntimeB", TargetKind.NODE, "runtime")
    OUTSIDE = Target("external:runtime:arn:x", TargetKind.EXTERNAL, "runtime")
    ARN = node_arn("runtime", "RuntimeB")
    OTHER = node_arn("runtime", "RuntimeA")

    @pytest.mark.parametrize(
        ("written", "scope"),
        [
            (ARN, GrantScope.TARGET),
            (under(ARN, "/runtime-endpoint/*"), GrantScope.TARGET),
            (under(ARN, ":alias"), GrantScope.TARGET),
            (OTHER, None),
            (under(OTHER, "/*"), None),
            (PolicyValue.known("*"), GrantScope.UNSCOPED),
            (pattern(AC, "runtime/*"), GrantScope.UNSCOPED),
            (PolicyValue.known("arn:aws:bedrock-agentcore:*:*:runtime/*"), GrantScope.UNSCOPED),
            (PolicyValue.known("arn:aws:s3:::bucket"), GrantScope.UNSCOPED),
            (pattern(AC, "runtime/agent-1"), GrantScope.UNSCOPED),
            # A wildcard right after the reference is a glob until the matcher says that
            # it is confined to the node (``confined``)
            (under(ARN, "*"), GrantScope.UNSCOPED),
            (PolicyValue((parameter_segment("RuntimeArn"),)), GrantScope.UNDETERMINED),
            (PolicyValue.unresolved(import_reference("shared-runtime")), GrantScope.UNDETERMINED),
            (PolicyValue.unresolved(), GrantScope.UNDETERMINED),
            (
                PolicyValue.of("arn:", PARTITION, ":s3:::", parameter_segment("Bucket")),
                GrantScope.UNDETERMINED,
            ),
        ],
    )
    def test_against_a_node(self, written: PolicyValue, scope: GrantScope | None) -> None:
        assert grant_scope(written, self.NODE) is scope

    @pytest.mark.parametrize(
        "written",
        [
            PolicyValue.known("arn:aws:s3:::bucket"),
            PolicyValue.known("arn:aws:s3:::bucket/*"),
            pattern(AC, "runtime/agent-1"),
            pattern(AC, "runtime/agent-1*"),
            under(ARN, "*"),
        ],
    )
    def test_text_or_a_glob_that_is_confined_to_the_node_is_scoped_to_it(
        self, written: PolicyValue
    ) -> None:
        """What the matcher proves of the pattern is the caller's to say (finding F7)."""
        assert grant_scope(written, self.NODE) is GrantScope.UNSCOPED
        assert grant_scope(written, self.NODE, confined=True) is GrantScope.TARGET
        # One resource the input does not create, named by text, is one resource as a
        # node is: a grant confined to it was written for it
        assert grant_scope(written, self.OUTSIDE) is GrantScope.UNSCOPED
        assert grant_scope(written, self.OUTSIDE, confined=True) is GrantScope.TARGET

    def test_confined_says_nothing_of_a_star_a_reference_or_what_cannot_be_told(self) -> None:
        unknown = PolicyValue((parameter_segment("RuntimeArn"),))

        assert grant_scope(PolicyValue.known("*"), self.NODE, confined=True) is GrantScope.UNSCOPED
        assert grant_scope(self.OTHER, self.NODE, confined=True) is None
        assert grant_scope(unknown, self.NODE, confined=True) is GrantScope.UNDETERMINED

    def test_a_pattern_anchored_to_a_node_grants_nothing_on_an_external_target(self) -> None:
        assert grant_scope(self.ARN, self.OUTSIDE) is None
        assert grant_scope(PolicyValue.known("arn:x"), self.OUTSIDE) is GrantScope.UNSCOPED

    def test_the_widths(self) -> None:
        widths = {scope: scope.width for scope in GrantScope}

        assert widths == {
            GrantScope.TARGET: 0,
            GrantScope.UNDETERMINED: 1,
            GrantScope.UNSCOPED: 2,
        }


def graph_of(*resources: ParsedResource) -> AccessScope:
    return scope_of(resources)


def resource(
    address: str, facts: dict[str, Any] | None, resource_type: str = "x"
) -> ParsedResource:
    properties: dict[str, Any] = {} if facts is None else {TC_KEY: facts}
    return ParsedResource(resource_type, address, address, "aws", properties)


class TestGates:
    @pytest.mark.parametrize(
        ("facts", "state"),
        [
            ({"kind": "runtime", "inbound_auth": "aws_iam"}, Tri.YES),
            ({"kind": "runtime", "inbound_auth": "custom_jwt"}, Tri.NO),
            ({"kind": "harness", "inbound_auth": "custom_jwt"}, Tri.NO),
            ({"kind": "gateway", "inbound_auth": "none"}, Tri.NO),
            ({"kind": "gateway", "inbound_auth": "authenticate_only"}, Tri.NO),
            ({"kind": "runtime", "inbound_auth": "unknown"}, Tri.MAYBE),
            ({"kind": "runtime"}, Tri.MAYBE),
            ({"kind": "runtime", "inbound_auth": True}, Tri.MAYBE),
            # A value the model does not know is read as unknown, not as "no"
            ({"kind": "runtime", "inbound_auth": "mutual_tls"}, Tri.MAYBE),
            ({"kind": "memory"}, Tri.YES),
            ({"kind": "memory", "inbound_auth": "custom_jwt"}, Tri.YES),
            (None, Tri.YES),
        ],
    )
    def test_inbound_auth(self, facts: dict[str, Any] | None, state: Tri) -> None:
        node = graph_of(resource("Target", facts)).nodes["Target"]

        assert gate_state(Gate.TARGET_USES_IAM_INBOUND_AUTH, node) is state

    @pytest.mark.parametrize(
        ("facts", "state"),
        [
            ({"kind": "code_interpreter", "has_execution_role": True}, Tri.YES),
            ({"kind": "browser", "has_execution_role": True}, Tri.YES),
            ({"kind": "code_interpreter", "has_execution_role": False}, Tri.NO),
            ({"kind": "browser", "has_execution_role": "unknown"}, Tri.MAYBE),
            ({"kind": "browser"}, Tri.MAYBE),
            # Only the booleans are definite
            ({"kind": "browser", "has_execution_role": "true"}, Tri.MAYBE),
            ({"kind": "runtime", "has_execution_role": False}, Tri.YES),
            (None, Tri.YES),
        ],
    )
    def test_execution_role(self, facts: dict[str, Any] | None, state: Tri) -> None:
        node = graph_of(resource("Target", facts)).nodes["Target"]

        assert gate_state(Gate.TARGET_HAS_EXECUTION_ROLE, node) is state

    @pytest.mark.parametrize("gate", [Gate.TARGET_IS_OWN, Gate.TARGET_IS_NOT_OWN])
    def test_whose_a_target_is_is_no_fact_of_the_target(self, gate: Gate) -> None:
        node = graph_of(resource("Target", {"kind": "runtime"})).nodes["Target"]

        assert gate_state(gate, node) is Tri.YES

    def test_facts_that_are_not_a_mapping_are_no_facts(self) -> None:
        broken = ParsedResource("x", "Target", "Target", "aws", {TC_KEY: ["kind", "runtime"]})
        node = graph_of(broken).nodes["Target"]

        assert access_adapters.facts_of(node) == {}
        assert access_adapters.kind_of(node) is None
        assert gate_state(Gate.TARGET_USES_IAM_INBOUND_AUTH, node) is Tri.YES


class TestEntryPoints:
    def test_runtimes_harnesses_and_open_gateways_sorted_by_address(self) -> None:
        graph = graph_of(
            resource("Zeta", {"kind": "runtime", "inbound_auth": "custom_jwt"}),
            resource("Harness", {"kind": "harness"}),
            resource("Open", {"kind": "gateway", "inbound_auth": "none"}),
            resource("Jwt", {"kind": "gateway", "inbound_auth": "custom_jwt"}),
            resource("Iam", {"kind": "gateway", "inbound_auth": "aws_iam"}),
            resource("SignedOnly", {"kind": "gateway", "inbound_auth": "authenticate_only"}),
            resource("Memory", {"kind": "memory"}),
            resource("Queue", None),
        )

        found = entry_points(only_scope(graph), Stack().roles())

        assert [(entry.address, entry.kind, entry.certainty) for entry in found] == [
            ("Harness", EntryKind.HARNESS, DEFINITE),
            ("Open", EntryKind.GATEWAY, DEFINITE),
            ("Zeta", EntryKind.RUNTIME, DEFINITE),
        ]

    @pytest.mark.parametrize("auth", ["unknown", None, 7, "mutual_tls"])
    def test_a_gateway_whose_auth_is_not_determined_is_a_conditional_entry(self, auth: Any) -> None:
        facts: dict[str, Any] = {"kind": "gateway"}
        if auth is not None:
            facts["inbound_auth"] = auth

        (entry,) = entry_points(graph_of(resource("Gateway", facts)), Stack().roles())

        assert entry.certainty is CONDITIONAL
        (assumption,) = entry.assumptions
        assert (assumption.kind, assumption.subject) == (AssumptionKind.GATE, "Gateway")

    @pytest.mark.parametrize("kind", ["unknown", "", 3, "memory", "other", "runtime_endpoint"])
    def test_what_is_no_agent_and_no_gateway_is_no_entry(self, kind: Any) -> None:
        assert entry_points(graph_of(resource("Node", {"kind": kind})), Stack().roles()) == ()

    def test_the_entry_kinds_are_the_kind_values_of_the_facts(self) -> None:
        assert {kind.value for kind in EntryKind} == {
            access_adapters.RUNTIME,
            access_adapters.HARNESS,
            access_adapters.GATEWAY,
        }
        assert access_adapters.AGENT_KINDS == {EntryKind.RUNTIME.value, EntryKind.HARNESS.value}

    def test_the_fact_names_are_those_of_the_typed_model_once_it_exists(self) -> None:
        model = pytest.importorskip(
            "threatcode.agentcore.model", reason="the typed model of stream KNOW is not merged"
        )

        assert {kind.value for kind in EntryKind} <= {kind.value for kind in model.Kind}
        assert access_adapters.AGENT_KINDS == {kind.value for kind in model.AGENT_KINDS}
        assert access_adapters.OPTIONAL_ROLE_KINDS == {
            kind.value for kind in model.OPTIONAL_ROLE_KINDS
        }
        auth = {value.value for value in model.InboundAuth} - {model.UNKNOWN}
        assert access_adapters.INBOUND_AUTH_VALUES == auth
        assert access_adapters.IAM_INBOUND_AUTH == model.InboundAuth.AWS_IAM.value
        assert access_adapters.NO_INBOUND_AUTH == model.InboundAuth.NONE.value
        assert TC_KEY == model.RESERVED_KEY
        fields = model.field_types(model.Runtime) | model.field_types(model.CodeInterpreter)
        assert {access_adapters.INBOUND_AUTH_FACT, access_adapters.HAS_EXECUTION_ROLE_FACT} <= set(
            fields
        )


class TestTargets:
    def stack(self) -> Stack:
        stack = Stack()
        stack.memory("Memory")
        stack.secret("Secret")
        stack.runtime("Runtime")
        stack.other("Queue")
        stack.role("Role")
        return stack

    def test_the_nodes_a_capability_applies_to_sorted_by_address(self) -> None:
        found = targets(self.stack().graph(), CATALOG)

        assert [(target.address, target.kind, target.resource_kind) for target in found] == [
            ("Memory", TargetKind.NODE, "memory"),
            ("Role", TargetKind.NODE, "aws_iam_role"),
            ("Runtime", TargetKind.NODE, "runtime"),
            ("Secret", TargetKind.NODE, "aws_secretsmanager_secret"),
        ]

    def test_only_the_kinds_the_catalog_names(self) -> None:
        found = targets(self.stack().graph(), catalog_of("memory.read", "secrets.read"))

        assert [target.address for target in found] == ["Memory", "Secret"]

    def test_an_empty_catalog_has_no_targets(self) -> None:
        assert targets(self.stack().graph(), access_adapters.EmptyCatalog()) == ()

    def test_distinct_capability_ids_give_distinct_rule_ids(self) -> None:
        ids = [capability.id for capability in CAPABILITIES]
        rules = {path_rule_id(PathClass.PATH, capability) for capability in ids}
        role_rules = {path_rule_id(PathClass.UNSCOPED_GRANT, capability) for capability in ids}

        assert len(rules) == len(role_rules) == len(ids)
        assert not rules & role_rules


class TestOwnTargets:
    def graph(self) -> AccessScope:
        runtime = ParsedResource(
            "x",
            "Runtime",
            "Runtime",
            "aws",
            {TC_KEY: {"kind": "runtime"}},
            resolution=Resolution(
                address="Runtime",
                resolved=MapValue(),
                reads={
                    ("RoleArn",): (NodeAttribute("Role", "Arn", Access.GET_ATT),),
                    ("Memory",): (
                        NodeAttribute("Memory", "", Access.OBJECT, Certainty.CONDITIONAL),
                        AnyInstance("aws_memory.per", ("Memory", "OtherMemory")),
                    ),
                    ("Image",): (Unfollowed(Reason.LOCAL_VALUE, "local.image"),),
                    ("Gone",): (NodeAttribute("NotInTheInput", "Arn", Access.GET_ATT),),
                },
            ),
        )
        memory = ParsedResource(
            "x",
            "Memory",
            "Memory",
            "aws",
            resolution=Resolution(
                address="Memory",
                resolved=MapValue(),
                reads={("Key",): (NodeAttribute("Key", "Arn", Access.GET_ATT),)},
            ),
        )
        refers_back = ParsedResource(
            "x",
            "Endpoint",
            "Endpoint",
            "aws",
            resolution=Resolution(
                address="Endpoint",
                resolved=MapValue(),
                reads={("Runtime",): (NodeAttribute("Runtime", "Arn", Access.GET_ATT),)},
            ),
        )
        others = [resource(name, None) for name in ("Role", "OtherMemory", "Key")]
        return graph_of(runtime, memory, refers_back, *others)

    def test_the_entry_and_what_its_properties_refer_to_directly(self) -> None:
        own = own_targets(EntryPoint("Runtime", EntryKind.RUNTIME), self.graph())

        # A conditional reference counts. Unknown reach, what was not followed, a second
        # step (the key of its memory) and a node that refers to the entry do not.
        assert own == {"Runtime", "Role", "Memory"}

    def test_an_entry_that_is_no_node_owns_itself_only(self) -> None:
        assert own_targets(EntryPoint("Elsewhere", EntryKind.RUNTIME), self.graph()) == {
            "Elsewhere"
        }

    @staticmethod
    def referring(entry_kind: str, *named: tuple[str, str | None]) -> AccessScope:
        """An entry of a kind that refers to each of ``named``: an address and its kind."""
        entry = ParsedResource(
            "x",
            "Entry",
            "Entry",
            "aws",
            {TC_KEY: {"kind": entry_kind}},
            resolution=Resolution(
                address="Entry",
                resolved=MapValue(),
                reads={
                    ("Names", index): (NodeAttribute(address, "Arn", Access.GET_ATT),)
                    for index, (address, _) in enumerate(named)
                },
            ),
        )
        others = [
            resource(address, None if kind is None else {"kind": kind})
            for address, kind in named
            if address != "Entry"
        ]
        return graph_of(entry, *others)

    @pytest.mark.parametrize("entry_kind", ["runtime", "harness", "gateway"])
    @pytest.mark.parametrize("other", sorted(access.NOT_OWNED_KINDS))
    def test_another_agent_or_gateway_is_never_its_own(self, entry_kind: str, other: str) -> None:
        graph = self.referring(entry_kind, ("Other", other), ("Memory", "memory"))

        own = own_targets(EntryPoint("Entry", EntryKind(entry_kind)), graph)

        # The worker a coordinator names is another agent; the memory it names is its own
        assert own == {"Entry", "Memory"}

    @pytest.mark.parametrize(
        "kind", ["memory", "code_interpreter", "browser", "policy_engine", "gateway_target", None]
    )
    def test_anything_else_it_refers_to_is_its_own(self, kind: str | None) -> None:
        graph = self.referring("runtime", ("Named", kind))

        assert own_targets(EntryPoint("Entry", EntryKind.RUNTIME), graph) == {"Entry", "Named"}

    def test_the_kinds_that_are_never_owned_are_the_kinds_of_an_entry(self) -> None:
        assert access.NOT_OWNED_KINDS == {"runtime", "harness", "gateway"}
        assert access.NOT_OWNED_KINDS == {kind.value for kind in EntryKind}

    def test_an_entry_owns_itself_although_it_is_of_such_a_kind(self) -> None:
        graph = self.referring("runtime", ("Entry", "runtime"))

        assert own_targets(EntryPoint("Entry", EntryKind.RUNTIME), graph) == {"Entry"}


class TestSharedRole:
    def roles(self, *agents: str, tools: tuple[str, ...] = ()) -> Stack:
        stack = Stack()
        stack.role("Role")
        for agent in agents:
            stack.runtime(agent, "Role")
        for tool in tools:
            stack.interpreter(tool, "Role")
        return stack

    def entries(self, stack: Stack) -> tuple[EntryPoint, ...]:
        return entry_points(stack.graph(), stack.roles())

    def test_two_agents_on_one_role_share_it(self) -> None:
        stack = self.roles("A", "B")

        assert role_is_shared(stack.roles().roles[0], self.entries(stack))

    def test_one_agent_does_not(self) -> None:
        stack = self.roles("A")

        assert not role_is_shared(stack.roles().roles[0], self.entries(stack))

    def test_a_resource_that_is_no_entry_does_not_count(self) -> None:
        stack = self.roles("A", tools=("Interpreter", "Other"))

        assert not role_is_shared(stack.roles().roles[0], self.entries(stack))

    def test_a_conditional_binding_counts(self) -> None:
        stack = Stack()
        stack.role("Role")
        stack.runtime("A", "Role", binding=CONDITIONAL)
        stack.runtime("B", "Role", binding=CONDITIONAL)

        assert role_is_shared(stack.roles().roles[0], self.entries(stack))


class TestPremises:
    def stack(self, *arns: str) -> Stack:
        stack = Stack()
        stack.role("Role", [allow("s3:GetObject", list(arns))] if arns else [])
        return stack

    def bound(self, stack: Stack) -> dict[str, str]:
        premises = analysis_premises(stack.graph(), arns=stack.arns())
        assert premises.assumptions == ()
        return {binding.ref: binding.text for binding in premises.bindings}

    def test_an_input_that_names_no_partition_is_in_aws(self) -> None:
        assert self.bound(self.stack()) == {PARTITION_REFERENCE: "aws"}

    def test_the_one_partition_the_input_names_is_bound(self) -> None:
        govcloud = "arn:aws-us-gov:s3:::records/*"

        assert self.bound(self.stack(govcloud, "arn:aws-us-gov:s3:::logs")) == {
            PARTITION_REFERENCE: "aws-us-gov"
        }

    def test_more_than_one_partition_binds_nothing(self) -> None:
        assert self.bound(self.stack("arn:aws:s3:::a", "arn:aws-cn:s3:::b")) == {}

    def test_a_partition_inside_json_text_is_found(self) -> None:
        text = '{"Targets":[{"Arn":"arn:aws-cn:s3:::bucket"}]}'
        graph = graph_of(ParsedResource("aws_thing", "P", "P", "aws", {"config": text}))

        premises = analysis_premises(only_scope(graph), arns=Stack().arns())

        assert premises.bindings == (Binding(PARTITION_REFERENCE, "aws-cn"),)

    @pytest.mark.parametrize(
        "properties",
        [
            {"policy": '{"Statement":[{"Effect":"Allow","Resource":"arn:aws-cn:s3:::bucket"}]}'},
            {"PolicyDocument": {"Statement": [{"Resource": "arn:aws-cn:s3:::bucket"}]}},
            {"statement": [{"resources": ["arn:aws-cn:s3:::bucket"]}]},
        ],
        ids=["json-text", "mapping", "data-source-blocks"],
    )
    def test_a_partition_only_a_policy_document_names_is_not_bound(
        self, properties: dict[str, Any]
    ) -> None:
        """What a grant names is what is judged, not where the input is deployed."""
        graph = graph_of(ParsedResource("aws_iam_policy", "P", "P", "aws", properties))

        assert analysis_premises(only_scope(graph), arns=Stack().arns()).bindings == ()

    def test_a_policy_document_that_names_aws_keeps_the_default(self) -> None:
        text = '{"Statement":[{"Effect":"Allow","Resource":"arn:aws:s3:::bucket"}]}'
        graph = graph_of(ParsedResource("aws_iam_policy", "P", "P", "aws", {"policy": text}))

        assert analysis_premises(only_scope(graph), arns=Stack().arns()).bindings == (
            Binding(PARTITION_REFERENCE, "aws"),
        )

    def test_a_partition_named_outside_the_documents_is_bound_over_them(self) -> None:
        text = '{"Statement":[{"Effect":"Allow","Resource":"arn:aws-cn:s3:::bucket"}]}'
        graph = graph_of(
            ParsedResource("aws_iam_policy", "P", "P", "aws", {"policy": text}),
            ParsedResource("aws_sns_topic", "T", "T", "aws", {"arn": "arn:aws:sns:r:1:t"}),
        )

        assert analysis_premises(only_scope(graph), arns=Stack().arns()).bindings == (
            Binding(PARTITION_REFERENCE, "aws"),
        )

    def test_text_that_only_looks_like_an_arn_names_no_partition(self) -> None:
        graph = graph_of(
            ParsedResource("x", "N", "N", "aws", {"a": "barn:aws-cn:x", "b": ["arn:gcp:x:y"]})
        )

        assert analysis_premises(only_scope(graph), arns=Stack().arns()).bindings == (
            Binding(PARTITION_REFERENCE, "aws"),
        )

    def test_what_the_arn_source_knows_is_bound_once(self) -> None:
        class Source:
            def arn(self, node: Any) -> PolicyValue:
                return PolicyValue.unresolved()

            def bindings(self, nodes: Any) -> tuple[Binding, ...]:
                return (
                    Binding("node:A#arn", "arn:aws:s3:::a"),
                    Binding("node:A#arn", "arn:aws:s3:::other"),
                    Binding(PARTITION_REFERENCE, "aws-cn"),
                )

        premises = analysis_premises(self.stack().graph(), arns=Source())

        assert premises.bindings == (
            Binding(PARTITION_REFERENCE, "aws"),
            Binding("node:A#arn", "arn:aws:s3:::a"),
        )

    def test_the_default_source_binds_each_arn_to_the_arn_written_out(self) -> None:
        stack = self.stack()
        stack.runtime("Agent", "Role")

        bound = {
            binding.ref: str(binding.text) for binding in analysis_premises(stack.graph()).bindings
        }

        place = "<pseudo:AWS::Region>:<pseudo:AWS::AccountId>"
        assert bound == {
            PARTITION_REFERENCE: "aws",
            "node:Agent#arn": (
                f"arn:<pseudo:AWS::Partition>:bedrock-agentcore:{place}:runtime/<node:Agent#id>"
            ),
            "node:Role#arn": (
                "arn:<pseudo:AWS::Partition>:iam::<pseudo:AWS::AccountId>:role/<node:Role#name>"
            ),
        }


class TestWhatACapabilityNeedsElsewhere:
    def test_an_action_that_takes_no_resource_is_asked_on_every_resource(self) -> None:
        needs = Elsewhere(("ecr:GetAuthorizationToken",))

        assert needs.resources == (PolicyValue.known("*"),)

    def test_it_names_an_action_and_a_resource(self) -> None:
        with pytest.raises(ValueError, match="at least one action"):
            Elsewhere(())
        with pytest.raises(ValueError, match="resources"):
            Elsewhere(("a:B",), ())


class TestComposedArn:
    RUNTIME = "arn:${Partition}:bedrock-agentcore:${Region}:${Account}:runtime/${RuntimeId}"
    POLICY = (
        "arn:${Partition}:bedrock-agentcore:${Region}:${Account}:"
        "policy-engine/${PolicyEngineId}/policy/${PolicyId}"
    )

    def test_the_format_with_the_references_of_the_deployment_and_the_node(self) -> None:
        composed = access_adapters.composed_arn(self.RUNTIME, {"RuntimeId": ("RuntimeB", ID)})

        assert composed == node_arn("runtime", "RuntimeB")
        assert str(composed) == (
            "arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:"
            "<pseudo:AWS::AccountId>:runtime/<node:RuntimeB#id>"
        )

    def test_a_format_without_region_and_account(self) -> None:
        composed = access_adapters.composed_arn(
            "arn:${Partition}:s3:::${BucketName}", {"BucketName": ("Bucket", NAME)}
        )

        assert str(composed) == "arn:<pseudo:AWS::Partition>:s3:::<node:Bucket#name>"

    def test_a_resource_under_another_names_both(self) -> None:
        named = {"PolicyEngineId": ("Engine", ID), "PolicyId": ("Policy", ID)}

        composed = access_adapters.composed_arn(self.POLICY, named)

        assert composed is not None
        assert str(composed).endswith(":policy-engine/<node:Engine#id>/policy/<node:Policy#id>")
        assert access_iam.references_in(composed) == {"Engine", "Policy"}

    def test_every_reference_is_text_that_stands_for_itself(self) -> None:
        composed = access_adapters.composed_arn(self.RUNTIME, {"RuntimeId": ("RuntimeB", ID)})

        assert composed is not None
        unresolved = [part for part in composed.segments if not isinstance(part, Known)]
        assert [(part.literal, part.colons) for part in unresolved] == [(True, 0)] * 4
        assert [part.node for part in unresolved] == [False, False, False, True]

    def test_a_wildcard_of_the_stack_covers_the_composed_arn_for_certain(self) -> None:
        composed = access_adapters.composed_arn(self.RUNTIME, {"RuntimeId": ("RuntimeB", ID)})
        assert composed is not None
        statement = allow(f"{AC}:InvokeAgentRuntime", [pattern(AC, "runtime/*")])
        policies = iam.PolicySet(identity=(document("P", [statement]),))

        decision = iam.decide(policies, f"{AC}:InvokeAgentRuntime", composed)

        assert decision.certainty is iam.Certainty.DEFINITE

    @pytest.mark.parametrize(
        "named",
        [
            {},
            {"Other": ("RuntimeB", ID)},
            {"RuntimeId": ("RuntimeB", ARN)},
            {"RuntimeId": ("RuntimeB", "attr:custom")},
        ],
    )
    def test_nothing_is_guessed(self, named: dict[str, tuple[str, str]]) -> None:
        assert access_adapters.composed_arn(self.RUNTIME, named) is None

    def test_a_format_without_variables_is_text(self) -> None:
        assert access_adapters.composed_arn("arn:aws:s3:::fixed", {}) == PolicyValue.known(
            "arn:aws:s3:::fixed"
        )


def test_the_problem_fact_of_the_normalizer_is_read() -> None:
    node = graph_of(resource("Runtime", {"kind": "runtime", PROBLEM_FACT: "it broke"})).nodes[
        "Runtime"
    ]

    assert access_adapters.normalization_problem(node) == "it broke"
    assert access_adapters.normalization_problem(graph_of(resource("X", {})).nodes["X"]) is None


def test_everything_public_is_defined() -> None:
    for module in (access, access_adapters):
        for name in module.__all__:
            assert hasattr(module, name), name

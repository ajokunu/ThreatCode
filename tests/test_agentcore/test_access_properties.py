"""What holds of the access analysis whatever the input: the properties the plan asks for.

- A graph without an AgentCore entry point gives nothing and costs nothing.
- Metamorphic: renaming ids, reordering resources and adding an unrelated resource do
  not change the result.
- The output is identical across interpreter runs with different hash seeds.
- The number of questions to the IAM evaluator grows linearly with agents plus targets.
- The analysis never raises, on stacks generated at random.
"""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.test_agentcore.test_access_caps import many_memories
from tests.test_agentcore.test_access_fakes import (
    AC,
    CAPABILITIES,
    CATALOG,
    COMPUTED,
    ENDPOINT,
    MEMORY_READ,
    RECOVERED,
    TRUSTS_AGENTCORE,
    TRUSTS_LAMBDA,
    Stack,
    allow,
    pattern,
    run,
    trusting,
    under,
)
from tests.test_agentcore.test_access_shapes import (
    passrole_privesc,
    runtime_exec,
    scoped_roles,
    shared_wildcard_role,
    toolkit,
    with_session_resource,
)
from threatcode import iam
from threatcode.agentcore import access, access_iam
from threatcode.agentcore.access import (
    MAX_ASSUME_DEPTH,
    MAX_LISTED_REACH_PER_ENTRY,
    MAX_PATH_THREATS_PER_ENTRY,
    AccessAnalysis,
    TargetKind,
    own_targets,
)
from threatcode.iam.policy import PolicyValue
from threatcode.iam.roles import RoleAssembly, parameter_segment
from threatcode.ir.graph import InfraGraph
from threatcode.models.threat import ReachCertainty
from threatcode.parsers.base import ParsedOutput, ParsedResource

REPO = Path(__file__).resolve().parents[2]

# Deterministic by default, like the property tests of the IAM package. For a longer,
# randomized search set THREATCODE_ACCESS_EXAMPLES to the number of examples.
_SOAK = os.environ.get("THREATCODE_ACCESS_EXAMPLES", "")
PROPERTY = settings(
    max_examples=int(_SOAK) if _SOAK else 150,
    deadline=None,
    database=None,
    derandomize=not _SOAK,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)


# -- No agent, no analysis -------------------------------------------------------------------


class _Untouchable:
    """A catalog that fails when it is asked anything."""

    def capabilities(self) -> Any:
        raise AssertionError("the catalog was read for a graph without an entry point")

    def get(self, capability_id: str) -> Any:
        raise AssertionError("the catalog was read for a graph without an entry point")


def without_agents() -> Stack:
    """Everything the shared role stack has, except a runtime, a harness or an open gateway."""
    stack = Stack()
    stack.role("AgentRole", toolkit())
    stack.secret("Warehouse")
    stack.memory("Memory")
    stack.repository("Repo")
    stack.interpreter("Reports", "AgentRole")
    stack.function("Function", "AgentRole")
    stack.gateway("Gateway", "AgentRole", inbound_auth="custom_jwt")
    return stack


class TestWithoutAnAgent:
    def test_the_result_is_empty(self) -> None:
        assert run(without_agents()) == AccessAnalysis()

    def test_nothing_is_asked_and_the_catalog_is_not_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("the evaluator was asked for a graph without an entry point")

        for name in ("decide", "grants", "trust", "pass_role"):
            monkeypatch.setattr(access_iam.iam, name, refuse)
        stack = without_agents()

        analysis = access.analyze(stack.graph(), stack.roles(), _Untouchable())

        assert analysis == AccessAnalysis()
        assert analysis.operations == 0
        assert access.threats(analysis, _Untouchable(), stack.graph()) == []

    def test_an_empty_graph(self) -> None:
        assert access.analyze(InfraGraph(), RoleAssembly(), CATALOG) == AccessAnalysis()

    def test_a_graph_of_resources_that_carry_no_facts(self) -> None:
        resources = [
            ParsedResource("aws_s3_bucket", "aws_s3_bucket.a", "a", "aws", {"acl": "private"}),
            ParsedResource("aws_iam_role", "aws_iam_role.r", "r", "aws", {"name": "r"}),
        ]
        graph = InfraGraph.from_parsed(ParsedOutput(resources=resources, format_type="test"))

        assert access.analyze(graph, RoleAssembly(), CATALOG) == AccessAnalysis()

    def test_an_agent_and_an_empty_catalog_list_the_agent_and_ask_nothing(self) -> None:
        stack = shared_wildcard_role()
        analysis = access.analyze(
            stack.graph(), stack.roles(), access.adapters.EmptyCatalog(), arns=stack.arns()
        )

        assert [radius.agent for radius in analysis.blast_radius] == [
            "BillingRuntime",
            "SupportRuntime",
        ]
        assert analysis.blast_radius[0].roles == ("AgentRole",)
        assert (analysis.paths, analysis.unscoped, analysis.operations) == ((), (), 0)


# -- Metamorphic -------------------------------------------------------------------------------

SHAPES: dict[str, Callable[[], Stack]] = {
    "shared_wildcard_role": shared_wildcard_role,
    "scoped_roles": scoped_roles,
    "passrole_privesc": passrole_privesc,
    "runtime_exec": lambda: runtime_exec(wildcard=True),
    "interpreter": lambda: with_session_resource("interpreter"),
    "browser": lambda: with_session_resource("browser", has_role="unknown"),
    "past_the_caps": lambda: many_memories(MAX_PATH_THREATS_PER_ENTRY + 7, write=True),
}


def analysis_of(stack: Stack, order: list[str] | None = None) -> AccessAnalysis:
    return access.analyze(stack.graph(order), stack.roles(), CATALOG, arns=stack.arns())


def addresses_of(stack: Stack) -> list[str]:
    return list(stack.graph().nodes)


class TestReordering:
    @pytest.mark.parametrize("shape", sorted(SHAPES))
    def test_the_order_of_the_resources_changes_nothing(self, shape: str) -> None:
        stack = SHAPES[shape]()
        addresses = addresses_of(stack)
        baseline = analysis_of(stack)

        assert analysis_of(stack, list(reversed(addresses))) == baseline
        for seed in range(3):
            shuffled = list(addresses)
            random.Random(seed).shuffle(shuffled)
            assert analysis_of(stack, shuffled) == baseline

    def test_the_threats_are_the_same_too(self) -> None:
        stack = shared_wildcard_role()
        addresses = addresses_of(stack)

        def rendered(order: list[str]) -> list[dict[str, Any]]:
            graph = stack.graph(order)
            analysis = access.analyze(graph, stack.roles(), CATALOG, arns=stack.arns())
            return [threat.to_dict() for threat in access.threats(analysis, CATALOG, graph)]

        assert rendered(list(reversed(addresses))) == rendered(addresses)


class TestAnUnrelatedResource:
    @pytest.mark.parametrize("shape", sorted(SHAPES))
    def test_a_resource_no_capability_applies_to_changes_nothing(self, shape: str) -> None:
        baseline = run(SHAPES[shape]())
        stack = SHAPES[shape]()
        stack.other("AuditQueue")
        stack.other("Aardvark", "aws_sns_topic")

        assert run(stack) == baseline

    @pytest.mark.parametrize("shape", sorted(SHAPES))
    def test_a_role_no_agent_can_reach_changes_nothing(self, shape: str) -> None:
        baseline = run(SHAPES[shape]())
        stack = SHAPES[shape]()
        # No agent runs as it, and nothing lets one gain it: it trusts another service
        stack.role("BuildRole", [allow("*", "*")], trust=[trusting({"Service": "x.amazonaws.com"})])
        stack.function("BuildFunction", "BuildRole")

        changed = run(stack)

        # The role and its function are new targets of the pass-role, assume-role and
        # function capabilities, so more is asked; what is found is the same
        assert (changed.paths, changed.unscoped, changed.not_evaluable) == (
            baseline.paths,
            baseline.unscoped,
            baseline.not_evaluable,
        )
        assert changed.blast_radius == baseline.blast_radius or shape == "passrole_privesc"

    def test_a_role_that_cannot_be_passed_is_not_reported_as_passed(self) -> None:
        stack = passrole_privesc()
        stack.role("BuildRole", [allow("*", "*")], trust=[trusting({"Service": "x.amazonaws.com"})])

        (radius,) = run(stack).blast_radius

        assert "BuildRole" not in radius.roles
        assert not any(row.target == "BuildRole" for row in radius.reach)


def renamed(name: str) -> str:
    """Another name for a resource, which sorts differently."""
    return f"{name[::-1]}_x"


def original(name: str) -> str:
    return name[:-2][::-1]


def _back(text: str, names: dict[str, str]) -> str:
    """``text`` with every renamed address put back; longest names first."""
    for new in sorted(names, key=len, reverse=True):
        text = text.replace(new, names[new])
    return text


class TestRenaming:
    @pytest.mark.parametrize(
        "build", [shared_wildcard_role, scoped_roles], ids=["shared_wildcard_role", "scoped_roles"]
    )
    def test_the_names_of_the_resources_change_nothing_but_the_names(
        self, build: Callable[..., Stack]
    ) -> None:
        plain = build()
        other = build(renamed)
        names = {renamed(address): address for address in addresses_of(plain)}
        assert set(names) == set(addresses_of(other))

        baseline = run(plain)
        changed = run(other)

        def comparable(analysis: AccessAnalysis, back: dict[str, str]) -> Any:
            data = {
                "paths": sorted(
                    json.dumps(path.to_dict(), sort_keys=True) for path in analysis.paths
                ),
                "unscoped": sorted(
                    json.dumps(grant.to_metadata(), sort_keys=True) for grant in analysis.unscoped
                ),
                "gaps": sorted(json.dumps(gap.to_dict()) for gap in analysis.not_evaluable),
                "reach": sorted(
                    json.dumps({**row.to_dict(), "threat_id": bool(row.threat_id)}, sort_keys=True)
                    for radius in analysis.blast_radius
                    for row in radius.reach
                ),
                "roles": sorted(
                    json.dumps([radius.agent, list(radius.roles), radius.truncated])
                    for radius in analysis.blast_radius
                ),
            }
            return json.loads(_back(json.dumps(data), back))

        assert comparable(changed, names) == comparable(baseline, {})
        assert changed.operations == baseline.operations


# -- The hash seed ---------------------------------------------------------------------------


def snapshot() -> str:
    """Everything the analysis says about every shape, as text, in the order it says it."""
    found: dict[str, Any] = {}
    for name in sorted(SHAPES):
        stack = SHAPES[name]()
        graph = stack.graph()
        analysis = access.analyze(graph, stack.roles(), CATALOG, arns=stack.arns())
        found[name] = {
            "entries": [entry.address for entry in analysis.entries],
            "paths": [path.to_dict() for path in analysis.paths],
            "unscoped": [grant.to_metadata() for grant in analysis.unscoped],
            "not_evaluable": [gap.to_dict() for gap in analysis.not_evaluable],
            "blast_radius": [radius.to_dict() for radius in analysis.blast_radius],
            "operations": analysis.operations,
            "threats": [threat.to_dict() for threat in access.threats(analysis, CATALOG, graph)],
        }
    return json.dumps(found, indent=1)


def _snapshot_under(seed: str) -> str:
    environment = dict(os.environ)
    environment["PYTHONHASHSEED"] = seed
    environment["PYTHONPATH"] = os.pathsep.join([str(REPO / "src"), str(REPO)])
    code = "from tests.test_agentcore.test_access_properties import snapshot; print(snapshot())"
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_the_output_is_identical_under_different_hash_seeds() -> None:
    first = _snapshot_under("0")

    assert len(first) > 10_000
    assert json.loads(first)["shared_wildcard_role"]["operations"] > 0
    for seed in ("1", "4242"):
        assert _snapshot_under(seed) == first
    assert first.rstrip("\n") == snapshot()


# -- Scaling -----------------------------------------------------------------------------------


def shared_role(agents: int, memories: int) -> Stack:
    """Every agent runs as one role with the toolkit's wildcards."""
    stack = Stack()
    stack.role("AgentRole", toolkit())
    stack.secret("Warehouse")
    stack.role("ToolRole", [allow("secretsmanager:GetSecretValue", [stack.arn("Warehouse")])])
    stack.interpreter("Reports", "ToolRole")
    for index in range(memories):
        stack.memory(f"Memory{index:04d}")
    for index in range(agents):
        stack.runtime(f"Agent{index:04d}", "AgentRole")
    return stack


def scoped_agents(agents: int) -> Stack:
    """Every agent has a role of its own, scoped by reference to its own memory."""
    stack = Stack()
    for index in range(agents):
        stack.memory(f"Memory{index:04d}")
        stack.role(f"Role{index:04d}", [allow(MEMORY_READ, [stack.arn(f"Memory{index:04d}")])])
        stack.runtime(f"Agent{index:04d}", f"Role{index:04d}", refers_to=[f"Memory{index:04d}"])
    return stack


class TestScaling:
    def operations(self, agents: int, memories: int) -> int:
        return run(shared_role(agents, memories)).operations

    def test_the_questions_grow_linearly_with_agents_plus_targets(self) -> None:
        base = self.operations(2, 2)
        per_agent = (self.operations(4, 2) - base) // 2
        per_memory = (self.operations(2, 4) - base) // 2

        assert per_agent > 0 and per_memory > 0
        for agents, memories in ((4, 4), (8, 8), (16, 3), (3, 40), (40, 40)):
            want = base + per_agent * (agents - 2) + per_memory * (memories - 2)
            assert self.operations(agents, memories) == want, (agents, memories)

    def test_a_role_is_evaluated_once_however_many_agents_run_as_it(self) -> None:
        # More agents on the role are more targets of its wildcard on runtimes, and
        # nothing else: the reach of the role is not worked out again for each of them
        twenty = run(shared_role(20, 5))
        forty = run(shared_role(40, 5))
        per_agent = (forty.operations - twenty.operations) / 20

        assert (
            per_agent == (run(shared_role(4, 5)).operations - run(shared_role(2, 5)).operations) / 2
        )
        assert len(forty.paths) == 40 * MAX_PATH_THREATS_PER_ENTRY

    def test_scoped_roles_cost_the_same_for_each_agent(self) -> None:
        ten = run(scoped_agents(10)).operations
        twenty = run(scoped_agents(20)).operations
        forty = run(scoped_agents(40)).operations

        assert twenty - ten == 10 * (ten // 10)
        assert forty == 4 * ten
        assert run(scoped_agents(40)).paths == ()


# -- Never raises -----------------------------------------------------------------------------

_ACTIONS = sorted(
    {action for capability in CAPABILITIES for action in (*capability.all_of, *capability.any_of)}
    | {
        "*",
        f"{AC}:*",
        "ecr:GetAuthorizationToken",
        f"{AC}:CreateCodeInterpreter",
        f"{AC}:ConnectBrowserAutomationStream",
        "s3:*",
    }
)
_GLOBS = (
    "runtime/*",
    "memory/*",
    "code-interpreter-custom/*",
    "browser-custom/*",
    "harness/*",
    "runtime/a*",
    "*",
)
_LITERALS = (
    "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*",
    "arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/shared",
    "arn:aws:secretsmanager:eu-west-1:999999999999:secret:other-AbCdEf",
    "arn:aws-cn:iam::123456789012:role/*",
    "arn:aws:iam::123456789012:role/*",
    "not-an-arn",
)
_CONDITION = {"StringEquals": {"aws:ResourceTag/team": "a"}}
_AUTH = ("aws_iam", "custom_jwt", "none", "unknown", "something_new")
_HAS_ROLE: tuple[Any, ...] = (True, False, "unknown", None)


@st.composite
def stacks(draw: st.DrawFn) -> Stack:
    stack = Stack()
    roles = [f"Role{index}" for index in range(draw(st.integers(0, 4)))]
    plain: list[str] = []
    for kind, prefix, limit in (
        ("memory", "Memory", 3),
        ("secret", "Secret", 2),
        ("repository", "Repo", 2),
    ):
        for index in range(draw(st.integers(0, limit))):
            plain.append(getattr(stack, kind)(f"{prefix}{index}"))
    for role in roles:
        stack.role(role)

    def a_role() -> str | None:
        return draw(st.sampled_from([None, *roles]))

    tools: list[str] = []
    for index in range(draw(st.integers(0, 2))):
        role = a_role()
        tools.append(
            stack.interpreter(f"Tool{index}", role, has_role=draw(st.sampled_from(_HAS_ROLE)))
        )
    for index in range(draw(st.integers(0, 1))):
        tools.append(
            stack.browser(f"Browser{index}", a_role(), has_role=draw(st.sampled_from(_HAS_ROLE)))
        )
    for index in range(draw(st.integers(0, 1))):
        tools.append(stack.function(f"Function{index}", a_role()))
    agents: list[str] = []
    for index in range(draw(st.integers(0, 3))):
        refers = draw(st.lists(st.sampled_from(plain), max_size=2, unique=True)) if plain else []
        binding = draw(st.sampled_from([ReachCertainty.DEFINITE, ReachCertainty.CONDITIONAL]))
        agents.append(
            stack.runtime(
                f"Agent{index}",
                a_role(),
                refers_to=refers,
                inbound_auth=draw(st.sampled_from(_AUTH)),
                binding=binding,
            )
        )
    for index in range(draw(st.integers(0, 1))):
        agents.append(
            stack.harness(f"Harness{index}", a_role(), inbound_auth=draw(st.sampled_from(_AUTH)))
        )
    for index in range(draw(st.integers(0, 1))):
        agents.append(
            stack.gateway(f"Gateway{index}", a_role(), inbound_auth=draw(st.sampled_from(_AUTH)))
        )
    if draw(st.booleans()) and agents:
        stack.unresolved_role(draw(st.sampled_from(agents)))
    nodes = [*plain, *tools, *agents, *roles]

    def a_resource() -> Any:
        choice = draw(st.integers(0, 7 if nodes else 4))
        if choice == 0:
            return "*"
        if choice == 1:
            return pattern(AC, draw(st.sampled_from(_GLOBS)))
        if choice == 2:
            return draw(st.sampled_from(_LITERALS))
        if choice == 3:
            return PolicyValue((parameter_segment(draw(st.sampled_from(["A", "B"]))),))
        if choice == 4:
            return PolicyValue.unresolved()
        arn = stack.arn(draw(st.sampled_from(nodes)))
        if choice == 5:
            return arn
        return under(arn, draw(st.sampled_from(["/*", ENDPOINT, ":x", "*", "/runtime-endpoint/*"])))

    def a_statement() -> dict[str, Any]:
        statement: dict[str, Any] = {
            "Effect": draw(st.sampled_from(["Allow", "Allow", "Allow", "Deny"])),
            "Action": draw(
                st.lists(st.sampled_from(_ACTIONS), min_size=1, max_size=3, unique=True)
            ),
        }
        resources = [a_resource() for _ in range(draw(st.integers(1, 3)))]
        statement[draw(st.sampled_from(["Resource"] * 6 + ["NotResource"]))] = resources
        if draw(st.integers(0, 5)) == 0:
            statement["Condition"] = _CONDITION
        if draw(st.integers(0, 30)) == 0:
            # Not valid in an identity policy: the evaluator treats the policy as unreadable
            statement["Principal"] = {"AWS": "*"}
        return statement

    def a_trust() -> dict[str, Any]:
        choice = draw(st.integers(0, 5 if roles else 4))
        if choice == 0:
            return dict(TRUSTS_AGENTCORE)
        if choice == 1:
            return dict(TRUSTS_LAMBDA)
        if choice == 2:
            return trusting({"Service": "bedrock-agentcore.amazonaws.com"}, Condition=_CONDITION)
        if choice == 3:
            return trusting({"AWS": "*"})
        if choice == 4:
            return trusting({"AWS": "arn:aws:iam::123456789012:root"})
        return trusting({"AWS": [stack.arn(draw(st.sampled_from(roles)))]})

    for role in roles:
        policies = [
            [a_statement() for _ in range(draw(st.integers(1, 4)))]
            for _ in range(draw(st.integers(0, 3)))
        ]
        boundary = None
        if draw(st.integers(0, 4)) == 0:
            boundary = [allow(draw(st.sampled_from(["*", f"{AC}:*", "ecr:*"])), "*")]
        assumptions = draw(st.sampled_from([(), (), (), (RECOVERED,), (COMPUTED,)]))
        opaque = ("it is computed",) if draw(st.integers(0, 5)) == 0 else ()
        stack.role(
            role,
            *policies,
            trust=[a_trust() for _ in range(draw(st.integers(1, 2)))],
            boundary=boundary,
            opaque=opaque,
            assumptions=assumptions,
        )
    return stack


class TestNeverRaises:
    @PROPERTY
    @given(stacks())
    def test_any_stack_is_analyzed_without_a_failure(self, stack: Stack) -> None:
        graph = stack.graph()
        roles = stack.roles()
        arns = stack.arns()

        analysis = access.analyze(graph, roles, CATALOG, arns=arns)
        threats = access.threats(analysis, CATALOG, graph)

        # Nothing failed inside either: a failure would be listed as one
        assert "analysis_error" not in {gap.reason.value for gap in analysis.not_evaluable}
        entries = {entry.address: entry for entry in analysis.entries}
        assert [radius.agent for radius in analysis.blast_radius] == sorted(entries)

        goals = set()
        for path in analysis.paths:
            assert path.certainty is not ReachCertainty.UNKNOWN
            assert 1 <= len(path.hops) <= MAX_ASSUME_DEPTH + 1
            assert path.target not in own_targets(entries[path.entry], graph)
            goals.add((path.entry, path.target, path.capability))
        assert len(goals) == len(analysis.paths)
        for entry in entries:
            count = sum(1 for path in analysis.paths if path.entry == entry)
            assert count <= MAX_PATH_THREATS_PER_ENTRY

        for radius in analysis.blast_radius:
            rows = [(row.capability, row.target, row.role) for row in radius.reach]
            assert rows == sorted(set(rows))
            assert len(rows) <= MAX_LISTED_REACH_PER_ENTRY
            reported = {(row.capability, row.target) for row in radius.reach if row.threat_id}
            assert reported == {
                (path.capability, path.target)
                for path in analysis.paths
                if path.entry == radius.agent
            }
            assert all(not row.own for row in radius.reach if row.threat_id)

        for grant in analysis.unscoped:
            assert grant.certainty is not ReachCertainty.UNKNOWN
            assert set(grant.agents) <= set(entries)

        ids = [threat.id for threat in threats]
        assert len(ids) == len(set(ids))
        addresses = {gap.address for gap in analysis.not_evaluable}
        assert len(threats) == len(analysis.paths) + len(analysis.unscoped) + len(addresses)
        json.dumps([threat.to_dict() for threat in threats])

    @PROPERTY
    @given(stacks())
    def test_the_same_stack_gives_the_same_result_in_any_order(self, stack: Stack) -> None:
        first = access.analyze(stack.graph(), stack.roles(), CATALOG, arns=stack.arns())
        order = list(reversed(list(stack.graph().nodes)))
        second = access.analyze(stack.graph(order), stack.roles(), CATALOG, arns=stack.arns())

        assert second == first

    @PROPERTY
    @given(stacks())
    def test_no_hop_is_one_the_plain_evaluator_rules_out(self, stack: Stack) -> None:
        """A check from outside: what the analysis leaves out of a question adds no reach."""
        graph = stack.graph()
        roles = stack.roles()
        arns = stack.arns()
        analysis = access.analyze(graph, roles, CATALOG, arns=arns)
        wide = iam.Premises(
            assumptions=(
                iam.Assumption("pseudo:AWS::Region", "us-east-1"),
                iam.Assumption("pseudo:AWS::AccountId", "123456789012"),
                iam.Assumption("pseudo:AWS::Partition", "aws"),
            )
        )

        for path in analysis.paths:
            for hop in path.hops:
                capability = CATALOG.get(hop.capability)
                node = graph.get_node(hop.destination)
                assert capability is not None
                if node is None:
                    continue
                for entry in hop.evidence:
                    if entry.action not in (*capability.all_of, *capability.any_of):
                        continue
                    if entry.role == hop.destination or not entry.resource:
                        continue
                    role = roles.get(entry.role)
                    assert role is not None
                    decision = iam.decide(
                        role.policy_set(), entry.action, arns.arn(node), premises=wide
                    )
                    assert decision.certainty is not None, (path.to_dict(), entry.to_dict())


def test_an_external_target_is_never_a_node_and_never_gains_a_role() -> None:
    stack = Stack()
    outside = "arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/shared"
    stack.role("Role", [allow(_ACTIONS[0:0] or ["*"], [outside])])
    stack.runtime("Agent", "Role")

    analysis = run(stack)
    (radius,) = analysis.blast_radius

    assert radius.roles == ("Role",)
    assert all(row.target.startswith("external:") for row in radius.reach)
    assert {TargetKind.EXTERNAL.value} == {"external"}

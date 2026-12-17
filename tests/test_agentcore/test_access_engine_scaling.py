"""The policies of the policy engines are read once per analysis (review P2, finding 4).

A call through a gateway whose policy engine enforces its decisions rests on the
engine's policies (``access_adapters.PolicyEngines``). Each role that may invoke every
gateway asks about each gateway, so a check that reads every node for each pair of
role and gateway costs roles x gateways x nodes: the reviewer measured 4.3 s and
30.2 s on 100 and 200 gateways. The policies are now indexed once per analysis and the
answer is kept per gateway. These tests count reads, not seconds: a read of a policy's
facts by the access adapters, and a build of the index.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator, Mapping

import pytest

from tests.test_agentcore.test_access_fakes import AC, Stack, allow, pattern, run
from threatcode.agentcore import access_adapters
from threatcode.agentcore.access_adapters import PolicyEngines
from threatcode.ir.nodes import InfraNode
from threatcode.models.threat import AssumptionKind

INVOKE = f"{AC}:InvokeGateway"


def gateways_behind_engines(count: int, *, permits: bool = True) -> Stack:
    """``count`` agents, each with its own role that may invoke every gateway, and
    ``count`` gateways, each with its own engine that enforces and one policy in it."""
    stack = Stack()
    for index in range(count):
        engine = stack.engine(f"Engine{index:04d}")
        stack.policy(
            f"Policy{index:04d}",
            engine,
            permits_everything=permits,
            enforcement_mode="active",
        )
        stack.gateway(
            f"Gateway{index:04d}",
            inbound_auth="aws_iam",
            policy_engine_mode="enforce",
            engine=engine,
        )
        stack.role(f"Role{index:04d}", [allow(INVOKE, [pattern(AC, "gateway/*")])])
        stack.runtime(f"Agent{index:04d}", f"Role{index:04d}")
    return stack


def with_open_gateways(stack: Stack, count: int, *, permits: bool = True) -> Stack:
    """Add ``count`` gateways without inbound auth, each behind an engine of its own that
    enforces, with one policy in it and one target to forward to (review P2, finding 4:
    the hop an open gateway forwards asks about its engine too)."""
    for index in range(count):
        engine = stack.engine(f"OpenEngine{index:04d}")
        stack.policy(
            f"OpenPolicy{index:04d}",
            engine,
            permits_everything=permits,
            enforcement_mode="active",
        )
        gateway = stack.gateway(
            f"Open{index:04d}",
            inbound_auth="none",
            policy_engine_mode="enforce",
            engine=engine,
        )
        stack.gateway_target(f"OpenTarget{index:04d}", gateway)
    return stack


class _Reads:
    """Counts the reads of a policy's facts by the access adapters and builds of the index."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.policies: Counter[str] = Counter()
        self.builds = 0
        facts_of = access_adapters.facts_of
        build = PolicyEngines.of.__func__  # type: ignore[attr-defined]

        def counted_facts(node: InfraNode) -> Mapping[str, object]:
            found = facts_of(node)
            if found.get("kind") == "policy":
                self.policies[node.id] += 1
            return found

        def counted_build(
            cls: type[PolicyEngines], nodes: Mapping[str, InfraNode]
        ) -> PolicyEngines:
            self.builds += 1
            index: PolicyEngines = build(cls, nodes)
            return index

        monkeypatch.setattr(access_adapters, "facts_of", counted_facts)
        monkeypatch.setattr(PolicyEngines, "of", classmethod(counted_build))


@pytest.fixture
def reads(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Reads]:
    yield _Reads(monkeypatch)


class TestThePoliciesAreReadOnce:
    def test_each_policy_is_read_as_often_however_many_gateways_ask_about_it(
        self, reads: _Reads
    ) -> None:
        per_policy: dict[int, set[int]] = {}
        for count in (5, 20, 40):
            reads.policies.clear()
            reads.builds = 0
            analysis = run(gateways_behind_engines(count))

            # Every agent reaches every gateway: the analysis asked about each pair
            invoked = {
                (path.entry, path.target)
                for path in analysis.paths
                if path.capability == "gateway.invoke"
            }
            assert len(invoked) == count * count
            assert reads.builds == 1, count
            assert len(reads.policies) == count
            per_policy[count] = set(reads.policies.values())

        assert per_policy[5] == per_policy[20] == per_policy[40]
        assert len(per_policy[5]) == 1

    # Each open gateway also lists its targets by reading every node
    # (``access_adapters.open_gateway_targets``), policies among them, so for these the
    # test counts builds of the index, not reads of the policies' facts.

    def test_open_gateways_share_the_index_with_the_gateways_agents_invoke(
        self, reads: _Reads
    ) -> None:
        for count in (5, 20, 40):
            reads.builds = 0
            analysis = run(with_open_gateways(gateways_behind_engines(count), count))

            forwarded = {
                (path.entry, path.target, path.certainty.value)
                for path in analysis.paths
                if path.entry.startswith("Open") and path.capability == "gateway.invoke"
            }
            assert forwarded == {
                (f"Open{index:04d}", f"OpenTarget{index:04d}", "definite") for index in range(count)
            }
            # One index for the hop that invokes a gateway and the hop an open one forwards
            assert reads.builds == 1, count

    def test_an_open_gateway_alone_builds_the_index_once(self, reads: _Reads) -> None:
        for count in (5, 40):
            reads.builds = 0
            analysis = run(with_open_gateways(Stack(), count, permits=False))

            assert {path.certainty.value for path in analysis.paths} == {"conditional"}
            assert len(analysis.paths) == count
            assert reads.builds == 1, count

    def test_the_answer_is_the_same_as_without_the_index(self) -> None:
        stack = gateways_behind_engines(3, permits=False)
        graph = stack.graph()
        index = PolicyEngines.of(graph.nodes)

        for address in ("Gateway0000", "Gateway0001", "Gateway0002"):
            gateway = graph.nodes[address]
            alone = access_adapters.policy_engine_assumption(gateway, graph.nodes)
            assert alone is not None and alone.kind is AssumptionKind.LIMITED_BY
            assert access_adapters.policy_engine_assumption(gateway, graph.nodes, index) == alone

    def test_the_paths_are_definite_when_every_engine_holds_an_enforced_permit_of_everything(
        self,
    ) -> None:
        """The control: the stack is one whose hops the engines let through."""
        analysis = run(gateways_behind_engines(3))

        certainties = {
            p.certainty.value for p in analysis.paths if p.capability == "gateway.invoke"
        }
        assert certainties == {"definite"}
        conditional = run(gateways_behind_engines(3, permits=False))
        assert {
            p.certainty.value for p in conditional.paths if p.capability == "gateway.invoke"
        } == {"conditional"}

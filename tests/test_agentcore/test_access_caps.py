"""The caps of the access analysis, what happens past them, and what a failure leaves behind."""

from __future__ import annotations

import time
from typing import Any

import pytest

from tests.test_agentcore.test_access_fakes import (
    AC,
    CATALOG,
    MEMORY_READ,
    MEMORY_WRITE,
    SESSION,
    Stack,
    allow,
    catalog_of,
    direct,
    gaps_of,
    paths_of,
    pattern,
    run,
)
from threatcode.agentcore import access, access_paths, access_reach
from threatcode.agentcore.access import (
    MAX_ASSUME_DEPTH,
    MAX_LISTED_REACH_PER_ENTRY,
    MAX_PATH_THREATS_PER_ENTRY,
)
from threatcode.iam.policy import PolicyValue
from threatcode.ir.nodes import InfraNode
from threatcode.models.report import NotEvaluableReason
from threatcode.models.threat import ReachCertainty


def many_memories(count: int, *, write: bool = False) -> Stack:
    """One agent whose role reads, and may write, every memory; ``count`` memories of others."""
    stack = Stack()
    granted = [*MEMORY_READ, *MEMORY_WRITE] if write else list(MEMORY_READ)
    stack.role("Role", [allow(granted, [pattern(AC, "memory/*")])])
    stack.memory("OwnMemory")
    stack.runtime("Agent", "Role", refers_to=["OwnMemory"])
    for index in range(count):
        stack.memory(f"Memory{index:03d}")
    return stack


class TestPathThreatCap:
    def test_at_the_cap_nothing_is_cut(self) -> None:
        analysis = run(many_memories(MAX_PATH_THREATS_PER_ENTRY))
        (radius,) = analysis.blast_radius

        assert len(analysis.paths) == MAX_PATH_THREATS_PER_ENTRY
        assert not radius.truncated
        assert radius.aggregated == ()

    @pytest.mark.parametrize(
        ("count", "cut"),
        [
            (MAX_PATH_THREATS_PER_ENTRY - 1, False),
            (MAX_PATH_THREATS_PER_ENTRY, False),
            (MAX_PATH_THREATS_PER_ENTRY + 1, True),
        ],
    )
    def test_the_flag_says_exactly_whether_a_path_was_cut(self, count: int, cut: bool) -> None:
        """One under the cap, at it, and one over: the listed rows stay far below theirs."""
        analysis = run(many_memories(count))
        (radius,) = analysis.blast_radius

        assert len(radius.reach) == count + 1 < MAX_LISTED_REACH_PER_ENTRY
        assert len(analysis.paths) == min(count, MAX_PATH_THREATS_PER_ENTRY)
        assert radius.truncated is cut

    def test_past_the_cap_the_first_paths_by_order_are_threats(self) -> None:
        analysis = run(many_memories(MAX_PATH_THREATS_PER_ENTRY + 10))
        (radius,) = analysis.blast_radius

        assert [path.target for path in analysis.paths] == [
            f"Memory{index:03d}" for index in range(MAX_PATH_THREATS_PER_ENTRY)
        ]
        assert radius.truncated
        # What is past the cap on threats is still listed, without a threat id
        listed = {row.target: row.threat_id for row in radius.reach if not row.own}
        assert len(listed) == MAX_PATH_THREATS_PER_ENTRY + 10
        assert sum(1 for threat_id in listed.values() if threat_id) == MAX_PATH_THREATS_PER_ENTRY
        assert listed["Memory059"] == ""
        assert radius.aggregated == ()

    def test_the_surest_paths_come_first(self) -> None:
        stack = many_memories(MAX_PATH_THREATS_PER_ENTRY + 5, write=True)
        condition = {"StringEquals": {"aws:ResourceTag/team": "a"}}
        stack.role(
            "Role",
            [
                allow(MEMORY_READ, [pattern(AC, "memory/*")], Condition=condition),
                allow(MEMORY_WRITE, [pattern(AC, "memory/*")]),
            ],
        )

        analysis = run(stack)

        # 55 definite writes and 55 conditional reads: the cap keeps definite ones only
        assert {path.capability for path in analysis.paths} == {"memory.write"}
        assert {path.certainty for path in analysis.paths} == {ReachCertainty.DEFINITE}

    def test_the_role_level_finding_is_raised_once_whatever_the_count(self) -> None:
        analysis = run(many_memories(MAX_PATH_THREATS_PER_ENTRY + 10))

        assert [(grant.role, grant.capability) for grant in analysis.unscoped] == [
            ("Role", "memory.read")
        ]


class TestListedReachCap:
    def test_past_the_cap_the_rest_is_counted_per_role_and_capability(self) -> None:
        count = 150
        analysis = run(many_memories(count, write=True))
        (radius,) = analysis.blast_radius
        total = 2 * (count + 1)

        assert total > MAX_LISTED_REACH_PER_ENTRY
        assert radius.truncated
        assert len(radius.reach) == MAX_LISTED_REACH_PER_ENTRY
        assert sum(entry.targets for entry in radius.aggregated) == (
            total - MAX_LISTED_REACH_PER_ENTRY
        )
        assert {(entry.role, entry.capability) for entry in radius.aggregated} == {
            ("Role", "memory.write")
        }
        assert {entry.certainty for entry in radius.aggregated} == {ReachCertainty.DEFINITE}

    def test_every_threat_keeps_its_row(self) -> None:
        analysis = run(many_memories(150, write=True))
        (radius,) = analysis.blast_radius

        reported = {(row.capability, row.target) for row in radius.reach if row.threat_id}
        assert reported == {(path.capability, path.target) for path in analysis.paths}
        assert len(reported) == MAX_PATH_THREATS_PER_ENTRY

    def test_what_a_threat_reports_is_listed_before_inventory(self) -> None:
        stack = Stack()
        memories = [stack.memory(f"Memory{index:03d}") for index in range(210)]
        for index in range(3):
            stack.secret(f"Secret{index}")
        stack.role(
            "Role",
            [
                allow(MEMORY_READ, [stack.arn(memory) for memory in memories]),
                allow("secretsmanager:GetSecretValue", [pattern("secretsmanager", "secret:*")]),
            ],
        )
        stack.runtime("Agent", "Role")

        analysis = run(stack)
        (radius,) = analysis.blast_radius

        # 210 memories granted by reference are inventory and sort before the secrets;
        # the three paths to the secrets keep their rows all the same
        assert [path.capability for path in analysis.paths] == ["secrets.read"] * 3
        assert len(radius.reach) == MAX_LISTED_REACH_PER_ENTRY
        assert [row.target for row in radius.reach if row.threat_id] == [
            "Secret0",
            "Secret1",
            "Secret2",
        ]
        (counted,) = radius.aggregated
        assert (counted.capability, counted.targets) == ("memory.read", 13)
        assert radius.truncated

    def test_the_listed_rows_are_sorted_by_capability_target_and_role(self) -> None:
        analysis = run(many_memories(150, write=True))
        rows = [(row.capability, row.target, row.role) for row in analysis.blast_radius[0].reach]

        assert rows == sorted(rows)

    def test_the_count_of_what_is_not_listed_has_the_surest_certainty(self) -> None:
        stack = many_memories(250)
        condition = {"StringEquals": {"aws:ResourceTag/team": "a"}}
        stack.role("Role", [allow(MEMORY_READ, [pattern(AC, "memory/*")], Condition=condition)])

        (radius,) = run(stack).blast_radius

        (counted,) = radius.aggregated
        assert (counted.targets, counted.certainty) == (51, ReachCertainty.CONDITIONAL)


def chain(length: int) -> Stack:
    """An agent, then ``length`` interpreters, each of which may run code in the next."""
    stack = Stack()
    stack.secret("Secret")
    for index in range(length, 0, -1):
        statements: list[dict[str, Any]] = []
        if index < length:
            statements.append(allow(SESSION, [stack.arn(f"Tool{index + 1}")]))
        if index == min(length, MAX_ASSUME_DEPTH):
            statements.append(allow("secretsmanager:GetSecretValue", [stack.arn("Secret")]))
        stack.role(f"ToolRole{index}", statements)
        stack.interpreter(f"Tool{index}", f"ToolRole{index}")
    stack.role("AgentRole", [allow(SESSION, [stack.arn("Tool1")])])
    stack.runtime("Agent", "AgentRole")
    return stack


class TestAssumeDepth:
    def test_a_chain_as_long_as_the_cap_is_followed_to_its_end(self) -> None:
        analysis = run(chain(MAX_ASSUME_DEPTH))
        (radius,) = analysis.blast_radius

        (path,) = analysis.paths
        assert len(path.hops) == MAX_ASSUME_DEPTH + 1
        assert [hop.destination for hop in path.hops] == [
            "Tool1",
            "Tool2",
            "Tool3",
            "Tool4",
            "Secret",
        ]
        assert radius.roles == ("AgentRole", "ToolRole1", "ToolRole2", "ToolRole3", "ToolRole4")
        assert not radius.truncated

    def test_a_longer_chain_is_cut_and_says_so(self) -> None:
        analysis = run(chain(MAX_ASSUME_DEPTH + 2))
        (radius,) = analysis.blast_radius

        assert radius.roles == ("AgentRole", "ToolRole1", "ToolRole2", "ToolRole3", "ToolRole4")
        assert radius.truncated
        assert len(analysis.paths[0].hops) == MAX_ASSUME_DEPTH + 1
        # The hop that was not followed is still listed as reach
        assert ("interpreter.invoke", "Tool5") in {
            (row.capability, row.target) for row in radius.reach
        }

    def test_a_cycle_of_roles_ends(self) -> None:
        stack = Stack()
        stack.role("RoleA")
        stack.role("RoleB")
        stack.interpreter("ToolA", "RoleA")
        stack.interpreter("ToolB", "RoleB")
        stack.role("RoleA", [allow(SESSION, [stack.arn("ToolB")])])
        stack.role("RoleB", [allow(SESSION, [stack.arn("ToolA")])])
        stack.runtime("Agent", "RoleA")

        analysis = run(stack)
        (radius,) = analysis.blast_radius

        assert radius.roles == ("RoleA", "RoleB")
        assert not radius.truncated
        assert paths_of(analysis) == set()


class TestTheBestPathToARole:
    def stack(self) -> Stack:
        """Two ways to the admin role: one hop that is conditional, two hops that are definite."""
        stack = Stack()
        stack.secret("Secret")
        stack.role("AdminRole", [allow("secretsmanager:GetSecretValue", [stack.arn("Secret")])])
        stack.interpreter("Maybe", "AdminRole", has_role="unknown")
        stack.interpreter("Sure", "AdminRole")
        stack.role("StepRole", [allow(SESSION, [stack.arn("Sure")])])
        stack.interpreter("Step", "StepRole")
        stack.role("AgentRole", [allow(SESSION, [stack.arn("Maybe"), stack.arn("Step")])])
        stack.runtime("Agent", "AgentRole")
        return stack

    def test_a_role_is_entered_by_its_surest_path_then_its_shortest(self) -> None:
        analysis = run(self.stack())

        (path,) = analysis.paths
        assert path.certainty is ReachCertainty.DEFINITE
        assert [hop.destination for hop in path.hops] == ["Step", "Sure", "Secret"]
        assert analysis.blast_radius[0].roles == ("AgentRole", "StepRole", "AdminRole")

    def test_each_role_is_entered_once(self) -> None:
        (radius,) = run(self.stack()).blast_radius
        secret = [row for row in radius.reach if row.target == "Secret"]

        assert [(row.role, row.hops) for row in secret] == [("AdminRole", 3)]


class TestTheWorkIsBounded:
    def test_entries_past_the_cap_on_visits_are_listed_and_not_evaluated(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stack = Stack()
        stack.role("Role", [allow(MEMORY_READ, [pattern(AC, "memory/*")])])
        for index in range(5):
            stack.memory(f"Memory{index}")
        for name in ("A", "B", "C"):
            stack.runtime(name, "Role")
        monkeypatch.setattr(access_paths, "MAX_REACH_VISITS", 6)

        analysis = run(stack)

        walked, second, third = analysis.blast_radius
        assert len(walked.reach) == 5 and not walked.truncated
        assert len(second.reach) == 5
        assert (third.agent, third.reach, third.truncated) == ("C", (), True)
        assert gaps_of(analysis) == {("C", "evaluation_limit")}
        assert not any(path.entry == "C" for path in analysis.paths)

    def test_one_expensive_role_is_not_evaluable_and_the_others_are(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stack = Stack()
        for index in range(30):
            stack.memory(f"Memory{index:02d}")
        globs = [pattern(AC, f"memory/{'ab' * 20}{index}*") for index in range(40)]
        heavy = [allow(MEMORY_READ, globs) for _ in range(40)]
        stack.role("HeavyRole", heavy)
        stack.role("PlainRole", [allow(MEMORY_READ, [pattern(AC, "memory/*")])])
        stack.runtime("Heavy", "HeavyRole")
        stack.runtime("Plain", "PlainRole")
        monkeypatch.setattr(access_reach, "ROLE_STEP_BUDGET", 20_000)

        analysis = run(stack, catalog_of("memory.read"))

        assert gaps_of(analysis) == {("HeavyRole", "evaluation_limit")}
        heavy_radius, plain_radius = analysis.blast_radius
        assert [gap.reason for gap in heavy_radius.not_evaluable] == [
            NotEvaluableReason.EVALUATION_LIMIT
        ]
        assert plain_radius.not_evaluable == ()
        assert len([path for path in analysis.paths if path.entry == "Plain"]) == 30

    def test_a_policy_built_to_be_expensive_ends_within_its_budget(self) -> None:
        stack = Stack()
        for index in range(200):
            stack.memory(f"Memory{index:03d}")
        long = "a*" * 500
        statements = [
            allow(MEMORY_READ, [pattern(AC, f"memory/{long}{index}-{part}") for part in range(10)])
            for index in range(300)
        ]
        stack.role("Role", statements)
        stack.runtime("Agent", "Role")

        started = time.perf_counter()
        analysis = run(stack, catalog_of("memory.read", "memory.write"))
        elapsed = time.perf_counter() - started

        assert gaps_of(analysis) == {("Role", "evaluation_limit")}
        assert analysis.paths == ()
        # The budget is a number of steps, not a time; this bound is generous on purpose
        assert elapsed < 60


class _FailingArns:
    """An ARN source that fails on one node, as a defect elsewhere would."""

    def __init__(self, inner: Any, broken: str) -> None:
        self._inner = inner
        self._broken = broken

    def arn(self, node: InfraNode) -> PolicyValue:
        if node.id == self._broken:
            raise RuntimeError(f"no ARN for {node.id}")
        result: PolicyValue = self._inner.arn(node)
        return result

    def spelled(self, node: InfraNode) -> PolicyValue:
        return self.arn(node)

    def bindings(self, nodes: Any) -> tuple[Any, ...]:
        return ()


class TestAFailureIsAGap:
    def stack(self) -> Stack:
        stack = Stack()
        stack.memory("Memory")
        stack.secret("Secret")
        stack.role(
            "Role",
            [
                # Globs with no "/" in them, here and below: memory/* would make the
                # analysis spell every node while it reads the glob (a "/" after a memory
                # starts what lies inside it), and so reach the broken node before
                # memory.read is done
                allow(MEMORY_READ, [pattern(AC, "*")]),
                allow("secretsmanager:GetSecretValue", "*"),
            ],
        )
        stack.runtime("Agent", "Role")
        stack.role("OtherRole", [allow(MEMORY_READ, [pattern(AC, "*")])])
        stack.runtime("Other", "OtherRole")
        return stack

    def test_a_role_the_analysis_fails_on_is_reported_and_keeps_what_was_found(self) -> None:
        stack = self.stack()
        arns = _FailingArns(stack.arns(), "Secret")

        analysis = access.analyze(stack.graph(), stack.roles(), CATALOG, arns=arns)

        assert gaps_of(analysis) == {("Role", "analysis_error")}
        (gap,) = analysis.not_evaluable
        assert gap.detail == "RuntimeError: no ARN for Secret"
        # memory.read comes before secrets.read in the catalog and was worked out
        assert paths_of(analysis) == {
            direct("Agent", "Memory", "access", "memory.read"),
            direct("Other", "Memory", "access", "memory.read"),
        }

    def test_the_default_arn_source_finds_what_the_stack_s_own_finds(self) -> None:
        """The ARNs of the role model, bound to the ARNs written out, are the stack's ARNs."""
        stack = self.stack()

        analysis = access.analyze(stack.graph(), stack.roles(), CATALOG)

        assert gaps_of(analysis) == set()
        assert paths_of(analysis) == paths_of(run(stack))
        assert len(analysis.paths) == 3

    def test_an_entry_the_walk_fails_on_is_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        stack = self.stack()

        def broken(entry: Any, graph: Any, *_: Any) -> access.Ownership:
            if entry.address == "Agent":
                raise KeyError("lost")
            return access.Ownership(frozenset({entry.address}))

        monkeypatch.setattr(access_paths, "ownership", broken)

        analysis = run(stack)

        assert gaps_of(analysis) == {("Agent", "analysis_error")}
        first, second = analysis.blast_radius
        assert (first.agent, first.reach, first.truncated) == ("Agent", (), True)
        assert len(second.reach) == 1
        assert paths_of(analysis) == {direct("Other", "Memory", "access", "memory.read")}

    def test_a_long_message_of_a_failure_is_cut(self) -> None:
        stack = self.stack()

        class Loud(_FailingArns):
            def arn(self, node: InfraNode) -> PolicyValue:
                raise RuntimeError("x" * 1000)

        analysis = access.analyze(
            stack.graph(), stack.roles(), CATALOG, arns=Loud(stack.arns(), "")
        )

        assert {len(gap.detail) for gap in analysis.not_evaluable} == {200}

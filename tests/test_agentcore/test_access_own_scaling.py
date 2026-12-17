"""Finding an entry's own targets costs the same for each entry, however large the input.

Review P1 of ACCESS-5 measured 1.6 s, 5.8 s and 16.9 s for 100, 400 and 800 runtimes,
each with a role, a memory and a repository of its own: every entry read the stated
name of every node (2.56 million calls at 800). The names are now read once per
analysis (``access.StatedNames``). These tests count operations, as the other scaling
tests of the access analysis do, so they fail when the cost per entry grows with the
number of nodes, and never on a slow machine.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_access_findings import (
    PULL,
    TOKEN,
    allow,
    get_att,
    memory,
    repository,
    role,
    template,
)
from threatcode.agentcore import access, access_adapters
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam.match import Tri
from threatcode.iam.policy import MAX_PATTERN_LENGTH, Known, PolicyValue, Unresolved
from threatcode.ir.graph import InfraGraph
from threatcode.parsers.cloudformation import CloudFormationParser


def agents(count: int, *, partly_known: bool = False) -> dict[str, Any]:
    """``count`` runtimes, each with a role, a memory and a repository of its own, which it
    names by literal values: an environment variable and its container URI.

    With ``partly_known``, each agent also comes with a memory and a repository whose
    names are partly known (``${AWS::StackName}``), start and end with the known text of
    the agent's names, and still cannot be them: the text between the unknown parts is
    not in them. Each is compared with one name, so the agents stay each other's
    strangers and their memories and repositories their own (``StatedNames``).
    """
    resources: dict[str, Any] = {}
    for index in range(count):
        name = f"a{index:04d}"
        if partly_known:
            resources[f"Spare{index:04d}"] = {
                "Type": "AWS::BedrockAgentCore::Memory",
                "Properties": {
                    "Name": {"Fn::Sub": f"n${{AWS::StackName}}zz${{AWS::StackName}}_{name}"},
                    "EventExpiryDuration": 30,
                },
            }
            resources[f"Cache{index:04d}"] = {
                "Type": "AWS::ECR::Repository",
                "Properties": {
                    "RepositoryName": {
                        "Fn::Sub": f"i${{AWS::StackName}}zz${{AWS::StackName}}-{name}"
                    }
                },
            }
        # Scoped to its own memory and repository, so that what each agent reaches does
        # not grow with the input either
        resources[f"Role{index:04d}"] = role(
            allow("bedrock-agentcore:GetEvent", get_att(f"Memory{index:04d}", "MemoryArn")),
            allow(PULL, get_att(f"Images{index:04d}", "Arn")),
            TOKEN,
        )
        resources[f"Memory{index:04d}"] = {
            "Type": "AWS::BedrockAgentCore::Memory",
            "Properties": {"Name": f"notes_{name}", "EventExpiryDuration": 30},
        }
        resources[f"Images{index:04d}"] = repository(f"images-{name}")
        resources[f"Agent{index:04d}"] = {
            "Type": "AWS::BedrockAgentCore::Runtime",
            "Properties": {
                "AgentRuntimeName": f"agent_{name}",
                "RoleArn": get_att(f"Role{index:04d}", "Arn"),
                "AgentRuntimeArtifact": {
                    "ContainerConfiguration": {
                        "ContainerUri": (
                            f"123456789012.dkr.ecr.us-east-1.amazonaws.com/images-{name}:1"
                        )
                    }
                },
                "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
                "EnvironmentVariables": {"MEMORY_NAME": f"notes_{name}"},
            },
        }
    return template(**resources)


def shared_ends(count: int, *, sharing: bool = False) -> dict[str, Any]:
    """``agents(count)``, and beside each agent a memory and a repository whose names have
    nothing known at either end: ``${AWS::StackName}-m0001-${Env}``, the common shape
    review R of ACCESS-8 measured (finding 1). Every such name was compared with every
    value: 640 thousand comparisons at 800 agents.

    With ``sharing``, the known piece of each name is one the agent's value holds, and
    the name still cannot be the value: a second known piece (``-q-``) is not in it. So
    each value is compared with exactly one name of each kind.
    """
    data = agents(count)
    data.setdefault("Parameters", {})["Env"] = {"Type": "String"}
    for index in range(count):
        name = f"a{index:04d}"
        middle = f"_{name}${{AWS::StackName}}-q-" if sharing else f"-m{index:04d}-"
        spare = f"-{name}${{AWS::StackName}}-q-" if sharing else f"-r{index:04d}-"
        data["Resources"][f"Spare{index:04d}"] = {
            "Type": "AWS::BedrockAgentCore::Memory",
            "Properties": {
                "Name": {"Fn::Sub": f"${{AWS::StackName}}{middle}${{Env}}"},
                "EventExpiryDuration": 30,
            },
        }
        data["Resources"][f"Cache{index:04d}"] = {
            "Type": "AWS::ECR::Repository",
            "Properties": {"RepositoryName": {"Fn::Sub": f"${{AWS::StackName}}{spare}${{Env}}"}},
        }
    return data


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


class TestOwnTargetsScale:
    SIZES = (4, 8, 16, 40)

    def counted(
        self,
        engine: HybridEngine,
        monkeypatch: pytest.MonkeyPatch,
        count: int,
    ) -> tuple[int, int]:
        """The calls of ``stated_name_of`` and of ``ImageRepository.is_named_by`` in one scan."""
        calls = {"named": 0, "compared": 0}
        stated_name_of = access_adapters.stated_name_of
        is_named_by = access_adapters.ImageRepository.is_named_by

        def counting_name(node: Any, graph: Any) -> str | None:
            calls["named"] += 1
            return stated_name_of(node, graph)

        def counting_compare(self: access_adapters.ImageRepository, other: Any) -> bool:
            calls["compared"] += 1
            return is_named_by(self, other)

        monkeypatch.setattr(access_adapters, "stated_name_of", counting_name)
        monkeypatch.setattr(access_adapters.ImageRepository, "is_named_by", counting_compare)
        graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(agents(count)))
        report = engine.analyze(graph, input_file="template.json")
        monkeypatch.undo()

        # Each agent's memory and repository are its own: no path finding at all
        assert not [threat for threat in report.threats if threat.agent_path is not None]
        own = [row for radius in report.agent_blast_radius for row in radius.reach if row.own]
        assert len(own) == 2 * count
        return calls["named"], calls["compared"]

    @pytest.mark.parametrize("which", [0, 1], ids=["stated-names", "repository-comparisons"])
    def test_the_cost_grows_with_the_agents_and_no_faster(
        self, engine: HybridEngine, monkeypatch: pytest.MonkeyPatch, which: int
    ) -> None:
        def cost(count: int) -> int:
            return self.counted(engine, monkeypatch, count)[which]

        base = cost(2)
        per_agent = (cost(4) - base) // 2

        assert per_agent > 0
        for count in self.SIZES:
            assert cost(count) == base + per_agent * (count - 2), count

    def test_each_node_is_read_for_its_name_a_bounded_number_of_times(
        self, engine: HybridEngine, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Four nodes per agent (a role, a memory, a repository, a runtime): the per-agent
        # cost stays below a small multiple of that, never a multiple of the input
        named, compared = self.counted(engine, monkeypatch, 40)
        smaller, _ = self.counted(engine, monkeypatch, 20)

        assert named - smaller <= 20 * 4 * 2
        assert compared <= 40


class TestPartlyKnownNamesScale:
    """Review Q1 of ACCESS-5, finding 1: a name with unknown parts may keep a value from
    naming a node, so every such name of the kind is a candidate for every value. Each
    is filed under a known piece of it (``access.OpenNames``), and a value is compared
    (``iam.texts_equal``) only with the names whose piece, known start and known end it
    holds: the comparisons grow with the agents, not with their square.
    """

    def compared(
        self,
        engine: HybridEngine,
        monkeypatch: pytest.MonkeyPatch,
        count: int,
        data: dict[str, Any] | None = None,
    ) -> int:
        calls = {"compared": 0}
        texts_equal = access.texts_equal

        def counting(*args: Any, **kwargs: Any) -> Tri:
            calls["compared"] += 1
            return texts_equal(*args, **kwargs)

        monkeypatch.setattr(access, "texts_equal", counting)
        if data is None:
            data = agents(count, partly_known=True)
        graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data))
        report = engine.analyze(graph, input_file="template.json")
        monkeypatch.undo()

        # Each agent's memory and repository are still its own
        own = [row for radius in report.agent_blast_radius for row in radius.reach if row.own]
        assert len(own) == 2 * count
        return calls["compared"]

    def test_each_value_is_compared_with_the_names_that_share_its_ends(
        self, engine: HybridEngine, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # One memory name and one repository name per agent share the ends of its values
        for count in (2, 8, 40):
            assert self.compared(engine, monkeypatch, count) == 2 * count, count

    @pytest.mark.parametrize(("sharing", "per_agent"), [(False, 0), (True, 2)])
    def test_names_with_nothing_known_at_either_end_are_not_all_compared(
        self,
        engine: HybridEngine,
        monkeypatch: pytest.MonkeyPatch,
        sharing: bool,
        per_agent: int,
    ) -> None:
        # Through the engine, with each agent's memory and repository still its own
        for count in (2, 8, 40):
            data = shared_ends(count, sharing=sharing)
            assert self.compared(engine, monkeypatch, count, data) == per_agent * count, count

    @pytest.mark.parametrize(("sharing", "per_agent"), [(False, 0), (True, 2)])
    def test_the_comparisons_at_100_200_400_and_800_names(
        self, monkeypatch: pytest.MonkeyPatch, sharing: bool, per_agent: int
    ) -> None:
        # Review R measured 10, 40, 160 and 640 thousand comparisons here before; each
        # agent's two values are asked as the analysis asks them (``StatedNames.named``)
        for count in (100, 200, 400, 800):
            graph = InfraGraph.from_parsed(
                CloudFormationParser(resolve=True).parse(shared_ends(count, sharing=sharing))
            )
            names = access.StatedNames(only_scope(graph))
            calls = {"compared": 0}
            texts_equal = access.texts_equal

            def counting(*args: Any, **kwargs: Any) -> Tri:
                calls["compared"] += 1
                return texts_equal(*args, **kwargs)

            monkeypatch.setattr(access, "texts_equal", counting)
            for index in range(count):
                name = f"a{index:04d}"
                assert names.named(f"notes_{name}") == (f"Memory{index:04d}",)
                assert names.named(f"images-{name}") == (f"Images{index:04d}",)
            monkeypatch.undo()

            assert calls["compared"] == per_agent * count, count


class TestTheWindowsOfTheIndex:
    """Review 14, item 14-2: finding the candidates slid one window per distinct piece
    length over the value, so its cost grew with the length of the value times the sum
    of the distinct piece lengths. A name is now filed under at most
    ``access.FILED_PIECE_LENGTH`` characters of its longest known piece, so a value is
    read in at most that many window lengths: at most ``FILED_PIECE_LENGTH`` windows per
    character of the value. A value over the length cap slides none.
    """

    @staticmethod
    def counted(monkeypatch: pytest.MonkeyPatch) -> list[int]:
        windows = [0]
        pieces = access._pieces

        def counting(text: str, length: int) -> dict[str, None]:
            windows[0] += len(text) - length + 1
            return pieces(text, length)

        monkeypatch.setattr(access, "_pieces", counting)
        return windows

    @staticmethod
    def names(count: int) -> access.OpenNames:
        """``count`` names whose longest known pieces have ``count`` different lengths."""
        indexed = access.OpenNames()
        for length in range(1, count + 1):
            piece = ("k" * length)[:-1] + "z"
            indexed.add(PolicyValue((Unresolved(ref="P"), Known(piece), Unresolved(ref="Q"))))
        return indexed

    def test_2000_lengths_and_a_value_at_the_cap(self, monkeypatch: pytest.MonkeyPatch) -> None:
        indexed = self.names(2000)
        windows = self.counted(monkeypatch)
        for value in ("k" * MAX_PATTERN_LENGTH, "k" * (MAX_PATTERN_LENGTH - 1) + "z"):
            assert indexed.could_be(value) is any(
                access.name_could_be(form, value) for form in indexed.every_name
            )

        # Before, the first value alone slid 2,049,000 windows
        assert windows[0] <= 2 * access.FILED_PIECE_LENGTH * MAX_PATTERN_LENGTH

    def test_a_value_of_a_megabyte_slides_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        indexed = self.names(60)
        windows = self.counted(monkeypatch)

        assert indexed.could_be("k" * 1_000_000) is False
        assert indexed.could_be("k" * 1_000_000 + "z") is True
        assert windows == [0]

    def test_through_the_stated_names_a_value_of_a_megabyte_names_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The value is a stated name, and no other memory could have it: still nothing."""
        megabyte = "n" * 1_000_000
        notes = memory()
        notes["Properties"]["Name"] = megabyte
        resources: dict[str, Any] = {"Notes": notes}
        for index in range(1, 61):
            other = memory()
            other["Properties"]["Name"] = {"Fn::Sub": "${MemoryName}" + "k" * index}
            resources[f"Other{index}"] = other
        data = template(**resources)
        data["Parameters"] = {"MemoryName": {"Type": "String", "Default": "archive"}}
        names = access.StatedNames(
            only_scope(InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data)))
        )
        windows = self.counted(monkeypatch)

        assert names.named(megabyte) == ()
        assert windows == [0]

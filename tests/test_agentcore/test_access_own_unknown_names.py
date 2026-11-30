"""A literal names a node only where no other node of the kind could have that name.

Review Q1 of ACCESS-5 (finding 1) found that a second memory whose name comes from a
parameter, from ``${AWS::StackName}`` or is known only after apply still let the first
memory be the entry's own by an environment variable, and its path finding went away,
although the input does not prove that the two names differ. Now a node of the same
kind whose name could equal the value keeps it from naming anything
(``access.StatedNames.could_be_named``): the known parts of the name match the value
with any text in the unknown parts, and a name with no known part, or none at all
(AWS makes one), could be anything. A name whose known parts cannot match the value
does not block. The same holds for the repository a container URI pulls from.

Every case runs through the real engine, as a template and, where the dialect has the
case, as a Terraform plan. The code interpreter's own reach (left open by the review)
is at the end.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_access_findings import (
    allow,
    bucket,
    get_att,
    repository,
    role,
    template,
)
from tests.test_agentcore.test_access_own_literal import (
    BY_URI,
    MEMORY,
    PULL_ANY,
    READ,
    REPOSITORY,
    agent,
    by_variable,
    fixture_plan,
    named_memory,
    path_targets,
    rows,
    scan,
)
from threatcode.agentcore.access import StatedNames
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.models.threat import ReachCertainty
from threatcode.parsers.cloudformation import CloudFormationParser

NAME = "concierge_notes"
AC = "bedrock-agentcore:"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def two_memories(second: object, *, kind: str = "runtime") -> dict[str, Any]:
    """An entry that names ``Notes`` by an environment variable, and a second memory
    whose ``Name`` is ``second``."""
    other = named_memory("placeholder")
    other["Properties"]["Name"] = second
    data = template(
        Notes=named_memory(NAME),
        Other=other,
        **agent(kind, READ, environment={"MEMORY_NAME": NAME}),
    )
    data["Parameters"] = {"MemoryName": {"Type": "String", "Default": "archive"}}
    data["Conditions"] = {"Wide": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    return data


# -- A second memory ----------------------------------------------------------------------------


class TestASecondMemoryThatCouldHaveTheName:
    @pytest.mark.parametrize("kind", ["runtime", "harness"])
    @pytest.mark.parametrize(
        "second",
        [
            {"Ref": "MemoryName"},
            {"Fn::Sub": "${AWS::StackName}"},
            {"Fn::Sub": "${AWS::StackName}_notes"},
            {"Fn::Sub": "concierge_${MemoryName}"},
            {"Fn::Sub": "${AWS::Region}${MemoryName}"},
            {"Fn::If": ["Wide", NAME, "archive"]},
            {"Fn::If": ["Wide", {"Ref": "MemoryName"}, "archive"]},
        ],
        ids=[
            "parameter",
            "stack-name",
            "stack-name-and-suffix",
            "prefix-and-parameter",
            "no-known-part",
            "choice-with-the-name",
            "choice-with-a-parameter",
        ],
    )
    def test_keeps_the_first_from_being_own(
        self, engine: HybridEngine, kind: str, second: object
    ) -> None:
        report = scan(engine, two_memories(second, kind=kind))

        assert path_targets(report, "memory.read") == {"Notes", "Other"}
        row = rows(report, "memory.read")["Notes"]
        assert (row.own, row.own_named_by) == (False, ())

    @pytest.mark.parametrize("kind", ["runtime", "harness"])
    @pytest.mark.parametrize(
        "second",
        [
            "archive",
            {"Fn::Sub": "${AWS::StackName}_archive"},
            {"Fn::Sub": "archive_${AWS::StackName}"},
            {"Fn::Sub": "concierge_${MemoryName}_old"},
            {"Fn::If": ["Wide", "archive", "history"]},
        ],
        ids=["literal", "other-suffix", "other-prefix", "longer-suffix", "choice-of-others"],
    )
    def test_whose_known_parts_cannot_match_does_not(
        self, engine: HybridEngine, kind: str, second: object
    ) -> None:
        report = scan(engine, two_memories(second, kind=kind))

        assert path_targets(report, "memory.read") == {"Other"}
        row = rows(report, "memory.read")["Notes"]
        assert (row.own, row.own_named_by) == (True, by_variable("MEMORY_NAME"))

    def test_a_memory_of_another_name_is_the_control(self, engine: HybridEngine) -> None:
        """Without the second memory, the first is the entry's own."""
        data = two_memories("archive")
        del data["Resources"]["Other"]

        report = scan(engine, data)

        assert path_targets(report, "memory.read") == set()
        assert rows(report, "memory.read")["Notes"].own


# -- A node of another kind, and a node without a name -----------------------------------------


class TestOnlyTheSameKindBlocks:
    def test_a_bucket_whose_name_is_a_parameter_leaves_the_memory_own(
        self, engine: HybridEngine
    ) -> None:
        data = two_memories("archive")
        data["Resources"]["Data"] = bucket()
        data["Resources"]["Data"]["Properties"] = {"BucketName": {"Ref": "MemoryName"}}

        report = scan(engine, data)

        assert rows(report, "memory.read")["Notes"].own

    def test_a_bucket_without_a_name_keeps_another_bucket_from_being_own(
        self, engine: HybridEngine
    ) -> None:
        """AWS makes the name of a bucket the template does not name: it could be any."""
        read = allow("s3:GetObject", "*")
        named = template(
            Data=bucket("orders-data"), **agent("runtime", read, environment={"B": "orders-data"})
        )
        assert rows(scan(engine, named), "data.read")["Data"].own

        unnamed = copy.deepcopy(named)
        unnamed["Resources"]["Spare"] = bucket()
        report = scan(engine, unnamed)

        assert path_targets(report, "data.read") >= {"Data"}
        assert rows(report, "data.read")["Data"].own is False


# -- The repository a container URI pulls from ----------------------------------------------------


class TestASecondRepository:
    @pytest.mark.parametrize(
        "second",
        [{"Ref": "RepositoryName"}, {"Fn::Sub": "${AWS::StackName}"}, None],
        ids=["parameter", "stack-name", "no-name"],
    )
    def test_that_could_have_the_name_keeps_the_first_from_being_own(
        self, engine: HybridEngine, second: object
    ) -> None:
        spare = repository("placeholder")
        if second is None:
            del spare["Properties"]["RepositoryName"]
        else:
            spare["Properties"]["RepositoryName"] = second
        data = template(Images=repository("agents"), Spare=spare, **agent("runtime", PULL_ANY))
        data["Parameters"] = {"RepositoryName": {"Type": "String"}}

        report = scan(engine, data)

        assert "Images" in path_targets(report, "image.pull")
        row = rows(report, "image.pull")["Images"]
        assert (row.own, row.own_named_by) == (False, ())

    def test_whose_known_parts_cannot_match_does_not(self, engine: HybridEngine) -> None:
        spare = repository("placeholder")
        spare["Properties"]["RepositoryName"] = {"Fn::Sub": "${AWS::StackName}/cache"}
        data = template(Images=repository("agents"), Spare=spare, **agent("runtime", PULL_ANY))

        report = scan(engine, data)

        assert path_targets(report, "image.pull") == {"Spare"}
        row = rows(report, "image.pull")["Images"]
        assert (row.own, row.own_named_by) == (True, BY_URI)


# -- A Terraform plan ---------------------------------------------------------------------------


def with_copy(
    plan: dict[str, Any], address: str, copy_name: str, name: str | None
) -> dict[str, Any]:
    """The plan with a copy of the resource at ``address`` named ``copy_name``, whose name
    is ``name``, or known only after apply where ``name`` is None."""
    changed = copy.deepcopy(plan)
    kind = address.split(".")[0]
    new = f"{kind}.{copy_name}"

    def renamed(resource: dict[str, Any]) -> dict[str, Any]:
        found = copy.deepcopy(resource)
        found["address"], found["name"] = new, copy_name
        return found

    for listed in (changed["planned_values"]["root_module"]["resources"],):
        for resource in list(listed):
            if resource["address"] == address:
                added = renamed(resource)
                if name is None:
                    del added["values"]["name"]
                else:
                    added["values"]["name"] = name
                listed.append(added)
    for resource in list(changed["resource_changes"]):
        if resource["address"] == address:
            added = renamed(resource)
            if name is None:
                del added["change"]["after"]["name"]
                added["change"]["after_unknown"]["name"] = True
            else:
                added["change"]["after"]["name"] = name
            changed["resource_changes"].append(added)
    configured = changed["configuration"]["root_module"]["resources"]
    for resource in list(configured):
        if resource["address"] == address:
            added = renamed(resource)
            if name is None:
                added["expressions"]["name"] = {"references": ["random_pet.name.id"]}
            else:
                added["expressions"]["name"] = {"constant_value": name}
            configured.append(added)
    return changed


class TestInAPlan:
    def test_the_fixture_is_the_control(self, engine: HybridEngine) -> None:
        report = scan(engine, fixture_plan(), plan=True)

        assert rows(report, "memory.read")[MEMORY].own
        assert rows(report, "image.pull")[REPOSITORY].own

    def test_a_memory_whose_name_is_known_only_after_apply_blocks(
        self, engine: HybridEngine
    ) -> None:
        plan = with_copy(fixture_plan(), MEMORY, "other", None)

        report = scan(engine, plan, plan=True)

        assert MEMORY in path_targets(report, "memory.read")
        assert rows(report, "memory.read")[MEMORY].own is False

    def test_a_memory_of_another_name_does_not(self, engine: HybridEngine) -> None:
        plan = with_copy(fixture_plan(), MEMORY, "other", "archive_notes")

        report = scan(engine, plan, plan=True)

        assert path_targets(report, "memory.read") == {"aws_bedrockagentcore_memory.other"}
        assert rows(report, "memory.read")[MEMORY].own

    def test_a_repository_whose_name_is_known_only_after_apply_blocks(
        self, engine: HybridEngine
    ) -> None:
        plan = with_copy(fixture_plan(), REPOSITORY, "other", None)

        report = scan(engine, plan, plan=True)

        assert REPOSITORY in path_targets(report, "image.pull")
        assert rows(report, "image.pull")[REPOSITORY].own is False

    def test_a_repository_of_another_name_does_not(self, engine: HybridEngine) -> None:
        plan = with_copy(fixture_plan(), REPOSITORY, "other", "agents/cache")

        report = scan(engine, plan, plan=True)

        assert rows(report, "image.pull")[REPOSITORY].own


# -- The index itself ------------------------------------------------------------------------


class TestCouldBeNamed:
    def names(self, **memories: object) -> StatedNames:
        resources: dict[str, Any] = {}
        for address, name in memories.items():
            stated = named_memory("placeholder")
            stated["Properties"]["Name"] = name
            resources[address] = stated
        data = template(**resources)
        data["Parameters"] = {"P": {"Type": "String"}}
        return StatedNames(
            only_scope(InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data)))
        )

    @pytest.mark.parametrize(
        ("name", "could"),
        [
            ({"Fn::Sub": "a${P}z"}, True),
            ({"Fn::Sub": "a${P}y"}, False),
            ({"Fn::Sub": "b${P}z"}, False),
            ({"Fn::Sub": "ab${P}yz"}, False),
            ({"Fn::Sub": "a${P}m${P}z"}, True),
            ({"Fn::Sub": "a${P}q${P}z"}, False),
            ({"Fn::Sub": "a${AWS::StackName}"}, True),
            ({"Ref": "P"}, True),
        ],
    )
    def test_the_known_parts_decide(self, name: object, could: bool) -> None:
        names = self.names(Notes="amz", Other=name)

        assert names.could_be_named("memory", "amz") is could
        assert names.named("amz") == (() if could else ("Notes",))


# -- The code interpreter (left open by review Q1) ------------------------------------------------


def interpreter(name: str) -> dict[str, Any]:
    return {
        "Type": "AWS::BedrockAgentCore::CodeInterpreterCustom",
        "Properties": {
            "Name": name,
            "ExecutionRoleArn": get_att("ToolsRole", "Arn"),
            "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
        },
    }


def with_interpreter(environment: dict[str, str]) -> dict[str, Any]:
    """An entry that may run code in every interpreter, an interpreter whose role reads
    every bucket, and a bucket; and a memory of the interpreter's name."""
    start = allow([f"{AC}StartCodeInterpreterSession", f"{AC}InvokeCodeInterpreter"], "*")
    return template(
        Tools=interpreter("tools"),
        ToolsRole=role(allow("s3:GetObject", "*")),
        Data=bucket("orders-data"),
        Notes=named_memory("tools"),
        **agent("runtime", start, READ, environment=environment),
    )


class TestTheCodeInterpreter:
    def test_named_by_an_environment_variable_is_own_with_the_reason(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, with_interpreter({"TOOLS": "tools"}))

        row = rows(report, "interpreter.invoke")["Tools"]
        assert (row.own, row.own_named_by, row.certainty) == (
            True,
            by_variable("TOOLS"),
            ReachCertainty.DEFINITE,
        )
        # The memory of the same name is the entry's own too: the rule is per kind
        assert rows(report, "memory.read")["Notes"].own_named_by == by_variable("TOOLS")
        # What the interpreter's role reaches is not the entry's own
        assert path_targets(report, "data.read") == {"Data"}

    def test_not_named_is_not_own_and_the_path_finding_stays(self, engine: HybridEngine) -> None:
        report = scan(engine, with_interpreter({}))

        row = rows(report, "interpreter.invoke")["Tools"]
        assert (row.own, row.own_named_by) == (False, ())
        assert path_targets(report, "data.read") == {"Data"}
        assert path_targets(report, "memory.read") == {"Notes"}

    def test_a_second_interpreter_that_could_have_the_name_blocks(
        self, engine: HybridEngine
    ) -> None:
        data = with_interpreter({"TOOLS": "tools"})
        data["Resources"]["Spare"] = interpreter("placeholder")
        data["Resources"]["Spare"]["Properties"]["Name"] = {"Fn::Sub": "${AWS::StackName}"}

        report = scan(engine, data)

        assert rows(report, "interpreter.invoke")["Tools"].own is False
        # Only the interpreters: the memory of the name stays own
        assert rows(report, "memory.read")["Notes"].own

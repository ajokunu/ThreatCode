"""Which literal values of an entry name its own targets, and the reason the report gives.

Review P2 of ACCESS-5 found two ways a literal made another resource the agent's own,
which removes a path finding: any key that reads like ``ContainerUri`` (a tag, an
environment variable) was taken as the image the agent runs, and any whole value of the
entry (the plan's ``region``, an enum such as ``PUBLIC``, ``DEBUG=true``) could equal a
resource's name. Now only two properties count, each at its exact path
(``access_adapters.ENTRY_CONFIGURATION``): the URI in the property that states the
entry's artifact, and the values of the environment variables it passes to its code;
and a value that is empty, a number or a word such as ``true`` names nothing. A reach
row whose target is own only because of such a literal says which one
(``Reach.own_named_by``).

Every reverse case below keeps its path finding, in a template and in a Terraform plan,
with a runtime and with a harness as the entry.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_access_findings import (
    PULL,
    STACK,
    TOKEN,
    allow,
    get_att,
    memory,
    repository,
    role,
    runtime,
    sub,
    template,
)
from threatcode.agentcore import access_adapters, model, snapshots, tc_facts
from threatcode.agentcore.access_adapters import ENTRY_CONFIGURATION, can_name_a_resource
from threatcode.engine.hybrid import HybridEngine
from threatcode.formatters.markdown import format_markdown
from threatcode.iam.policy import MAX_PATTERN_LENGTH
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import EntryKind, OwnNamedBy, OwnNamedByKind, Reach, ThreatReport
from threatcode.models.threat import ReachCertainty
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"
OWN_BY_NAME = FIXTURES / "own_by_name"

READ = allow("bedrock-agentcore:GetEvent", sub(STACK + "memory/*"))
PULL_ANY = allow(PULL, "*")
URI = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents:latest"
OTHER_URI = "123456789012.dkr.ecr.us-east-1.amazonaws.com/other:latest"

BY_URI = (OwnNamedBy(OwnNamedByKind.CONTAINER_URI),)


def by_variable(*names: str) -> tuple[OwnNamedBy, ...]:
    return tuple(OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, name) for name in names)


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


# -- Writing the inputs -------------------------------------------------------------------------


def harness(role_name: str, **properties: Any) -> dict[str, Any]:
    """A harness that runs as a role, as the fixture ``harness`` writes one."""
    return {
        "Type": "AWS::BedrockAgentCore::Harness",
        "Properties": {
            "HarnessName": "agent",
            "ExecutionRoleArn": get_att(role_name, "Arn"),
            "Model": {"BedrockModelConfig": {"ModelId": "anthropic.claude-sonnet-4-20250514"}},
            "SystemPrompt": [{"Text": "You answer questions."}],
            **properties,
        },
    }


KINDS = ("runtime", "harness")


def agent(
    kind: str,
    *statements: dict[str, Any],
    environment: Mapping[str, object] | None = None,
    uri: object = URI,
    **properties: Any,
) -> dict[str, Any]:
    """An entry of ``kind`` with a role of its own holding ``statements``."""
    if kind == "runtime":
        stated = runtime("Role")
        stated["Properties"]["AgentRuntimeArtifact"]["ContainerConfiguration"]["ContainerUri"] = uri
    else:
        stated = harness(
            "Role", EnvironmentArtifact={"ContainerConfiguration": {"ContainerUri": uri}}
        )
    if environment is not None:
        stated["Properties"]["EnvironmentVariables"] = dict(environment)
    stated["Properties"].update(properties)
    return {"Role": role(*statements, TOKEN), "Agent": stated}


def named_memory(name: str) -> dict[str, Any]:
    found = memory()
    found["Properties"]["Name"] = name
    return found


def scan(engine: HybridEngine, data: dict[str, Any], *, plan: bool = False) -> ThreatReport:
    parser = TerraformPlanParser(resolve=True) if plan else CloudFormationParser(resolve=True)
    graph = InfraGraph.from_parsed(parser.parse(data))
    return engine.analyze(graph, input_file="plan.json" if plan else "template.json")


def path_targets(report: ThreatReport, capability: str) -> set[str]:
    return {
        threat.agent_path.target
        for threat in report.threats
        if threat.agent_path is not None and threat.agent_path.capability == capability
    }


def rows(report: ThreatReport, capability: str) -> dict[str, Reach]:
    """The reach rows of the one agent of a report for a capability, by target."""
    (radius,) = report.agent_blast_radius
    return {row.target: row for row in radius.reach if row.capability == capability}


# -- A Terraform plan, made from the fixture own_by_name ---------------------------------------

RUNTIME = "aws_bedrockagentcore_agent_runtime.concierge"
REPOSITORY = "aws_ecr_repository.concierge"
MEMORY = "aws_bedrockagentcore_memory.concierge"
FIXTURE_URI = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/concierge:latest"
FIXTURE_OTHER_URI = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/other:latest"


def fixture_plan() -> dict[str, Any]:
    data: dict[str, Any] = json.loads((OWN_BY_NAME / "plan.json").read_text(encoding="utf-8"))
    return data


def as_harness(plan: dict[str, Any]) -> dict[str, Any]:
    """The plan with the fixture's runtime written as a harness of the same arguments."""
    text = json.dumps(plan)
    for runtime_name, harness_name in (
        ("aws_bedrockagentcore_agent_runtime", "aws_bedrockagentcore_harness"),
        ('"agent_runtime_artifact"', '"environment_artifact"'),
        ('"agent_runtime_name"', '"harness_name"'),
        ('"role_arn"', '"execution_role_arn"'),
    ):
        text = text.replace(runtime_name, harness_name)
    changed: dict[str, Any] = json.loads(text)
    return changed


def edit(plan: dict[str, Any], address: str, change: Callable[[dict[str, Any]], None]) -> None:
    """Apply ``change`` to the planned values of a resource, wherever the plan holds them,
    and write each argument it changes into the configuration as a constant."""
    before: dict[str, Any] = {}
    after: dict[str, Any] = {}
    for resource in plan["planned_values"]["root_module"]["resources"]:
        if resource["address"] == address:
            before = copy.deepcopy(resource["values"])
            change(resource["values"])
            after = resource["values"]
    for resource in plan["resource_changes"]:
        if resource["address"] == address:
            change(resource["change"]["after"])
    for resource in plan["configuration"]["root_module"]["resources"]:
        if resource["address"] == address:
            for key, value in after.items():
                if before.get(key) != value:
                    resource["expressions"][key] = _expression(value)


def _expression(value: Any) -> Any:
    """A planned value as the configuration writes it: a block as a list of blocks of
    expressions, anything else as a constant."""
    if isinstance(value, list) and value and all(isinstance(item, dict) for item in value):
        return [{key: _expression(item) for key, item in block.items()} for block in value]
    return {"constant_value": value}


def plan_entry(plan: dict[str, Any], kind: str) -> tuple[dict[str, Any], str]:
    if kind == "harness":
        return as_harness(plan), "aws_bedrockagentcore_harness.concierge"
    return plan, RUNTIME


def set_uri(values: dict[str, Any], uri: str, key: str) -> None:
    if key in values:
        values[key] = [{"container_configuration": [{"container_uri": uri}]}]


# -- 6A-1: the image is read only from the artifact --------------------------------------------


class TestOnlyTheArtifactNamesTheImage:
    @pytest.mark.parametrize("kind", KINDS)
    def test_the_artifact_names_the_repository(self, engine: HybridEngine, kind: str) -> None:
        report = scan(engine, template(Images=repository("agents"), **agent(kind, PULL_ANY)))

        assert path_targets(report, "image.pull") == set()
        row = rows(report, "image.pull")["Images"]
        assert (row.own, row.own_named_by, row.certainty) == (True, BY_URI, ReachCertainty.DEFINITE)

    @pytest.mark.parametrize("kind", KINDS)
    @pytest.mark.parametrize(
        "decoy",
        [
            {"Tags": {"ContainerUri": URI}},
            {"Tags": {"container_uri": URI}},
            {"environment": {"ContainerUri": URI}},
            {"environment": {"CONTAINER_URI": URI}},
            {"Description": URI},
        ],
        ids=["tag", "tag-snake", "environment", "environment-upper", "description"],
    )
    def test_a_uri_anywhere_else_names_nothing(
        self, engine: HybridEngine, kind: str, decoy: dict[str, Any]
    ) -> None:
        data = template(
            Images=repository("agents"), **agent(kind, PULL_ANY, uri=OTHER_URI, **decoy)
        )

        assert path_targets(scan(engine, data), "image.pull") == {"Images"}

    @pytest.mark.parametrize("kind", KINDS)
    def test_the_artifact_of_another_kind_names_nothing(
        self, engine: HybridEngine, kind: str
    ) -> None:
        # The other kind's artifact property is no property of this kind: it is not read
        other = (
            {"EnvironmentArtifact": {"ContainerConfiguration": {"ContainerUri": URI}}}
            if kind == "runtime"
            else {"AgentRuntimeArtifact": {"ContainerConfiguration": {"ContainerUri": URI}}}
        )
        data = template(
            Images=repository("agents"), **agent(kind, PULL_ANY, uri=OTHER_URI, **other)
        )

        assert path_targets(scan(engine, data), "image.pull") == {"Images"}

    @pytest.mark.parametrize("kind", KINDS)
    def test_in_a_plan_the_artifact_names_the_repository(
        self, engine: HybridEngine, kind: str
    ) -> None:
        plan, _ = plan_entry(fixture_plan(), kind)
        report = scan(engine, plan, plan=True)

        assert path_targets(report, "image.pull") == set()
        assert rows(report, "image.pull")[REPOSITORY].own_named_by == BY_URI

    @pytest.mark.parametrize("kind", KINDS)
    @pytest.mark.parametrize(
        "decoy",
        [
            lambda values: values.update(tags={"container_uri": FIXTURE_URI}),
            lambda values: values.update(tags={"ContainerUri": FIXTURE_URI}),
            lambda values: values.update(
                environment_variables={
                    "MEMORY_NAME": "concierge_notes",
                    "CONTAINER_URI": FIXTURE_URI,
                }
            ),
            lambda values: values.update(description=FIXTURE_URI),
        ],
        ids=["tag", "tag-camel", "environment", "description"],
    )
    def test_in_a_plan_a_uri_anywhere_else_names_nothing(
        self, engine: HybridEngine, kind: str, decoy: Callable[[dict[str, Any]], None]
    ) -> None:
        plan, address = plan_entry(fixture_plan(), kind)
        key = "agent_runtime_artifact" if kind == "runtime" else "environment_artifact"

        def change(values: dict[str, Any]) -> None:
            set_uri(values, FIXTURE_OTHER_URI, key)
            decoy(values)

        edit(plan, address, change)

        assert path_targets(scan(engine, plan, plan=True), "image.pull") == {REPOSITORY}


# -- 6A-2: only the values of the environment variables name a resource ------------------------


class TestOnlyTheEnvironmentNamesAResource:
    @pytest.mark.parametrize("kind", KINDS)
    def test_a_variable_names_the_memory_and_says_so(self, engine: HybridEngine, kind: str) -> None:
        data = template(
            Notes=memory(),
            **agent(kind, READ, environment={"MEMORY_NAME": "notes", "BACKUP": "notes"}),
        )
        report = scan(engine, data)

        assert path_targets(report, "memory.read") == set()
        row = rows(report, "memory.read")["Notes"]
        assert row.own and row.own_named_by == by_variable("BACKUP", "MEMORY_NAME")

    @pytest.mark.parametrize("kind", KINDS)
    @pytest.mark.parametrize(
        ("name", "decoy"),
        [
            ("notes", {"Description": "notes"}),
            ("notes", {"Tags": {"memory": "notes"}}),
            ("PUBLIC", {}),  # the runtime's NetworkMode; the harness states none
            ("anthropic.claude-sonnet-4-20250514", {}),  # the harness's model
            ("notes", {"AuthorizerConfiguration": {"CustomJWTAuthorizer": {"Name": "notes"}}}),
            ("notes", {"LifecycleConfiguration": {"Stage": "notes"}}),
            ("notes", {"environment": {"NESTED": {"Name": "notes"}}}),
        ],
        ids=["description", "tag", "enum", "model", "setting", "nested", "not-a-value"],
    )
    def test_a_value_anywhere_else_names_nothing(
        self, engine: HybridEngine, kind: str, name: str, decoy: dict[str, Any]
    ) -> None:
        data = template(Notes=named_memory(name), **agent(kind, READ, **decoy))

        assert path_targets(scan(engine, data), "memory.read") == {"Notes"}

    @pytest.mark.parametrize("kind", KINDS)
    def test_the_entrys_own_name_names_nothing(self, engine: HybridEngine, kind: str) -> None:
        own_name = {"AgentRuntimeName" if kind == "runtime" else "HarnessName": "notes"}
        data = template(Notes=memory(), **agent(kind, READ, **own_name))

        assert path_targets(scan(engine, data), "memory.read") == {"Notes"}

    WORDS = ("true", "false", "yes", "no", "on", "off", "null", "none")

    @pytest.mark.parametrize("kind", KINDS)
    @pytest.mark.parametrize(
        "value",
        [
            *WORDS,
            *(word.upper() for word in WORDS),
            *(word.capitalize() for word in WORDS),
            "tRuE",
            "0",
            "30",
            "-1",
            "1.5",
            "1e3",
            " 7 ",
        ],
    )
    def test_a_switch_or_a_number_names_nothing(
        self, engine: HybridEngine, kind: str, value: str
    ) -> None:
        data = template(
            Notes=named_memory(value), **agent(kind, READ, environment={"DEBUG": value})
        )

        assert path_targets(scan(engine, data), "memory.read") == {"Notes"}

    @pytest.mark.parametrize(
        "value",
        ["", " ", "true", "TRUE", "None", "12", "+3.5", ".5", "n" * (MAX_PATTERN_LENGTH + 1)],
    )
    def test_what_can_name_no_resource(self, value: str) -> None:
        assert not can_name_a_resource(value)

    @pytest.mark.parametrize(
        "value",
        ["notes", "prod", "true-copy", "trueish", "v1", "1a", "nan", "n" * MAX_PATTERN_LENGTH],
    )
    def test_what_can_name_a_resource(self, value: str) -> None:
        assert can_name_a_resource(value)

    @pytest.mark.parametrize("kind", KINDS)
    def test_in_a_plan_a_variable_names_the_memory(self, engine: HybridEngine, kind: str) -> None:
        plan, _ = plan_entry(fixture_plan(), kind)
        report = scan(engine, plan, plan=True)

        assert path_targets(report, "memory.read") == set()
        assert rows(report, "memory.read")[MEMORY].own_named_by == by_variable("MEMORY_NAME")

    @pytest.mark.parametrize("kind", KINDS)
    @pytest.mark.parametrize(
        ("name", "change"),
        [
            # The plan's region of the entry, and the runtime's network mode
            ("us-east-1", lambda values: None),
            ("PUBLIC", lambda values: None),
            ("notes", lambda values: values.update(tags={"memory": "notes"})),
            ("notes", lambda values: values.update(description="notes")),
            ("true", lambda values: values.update(environment_variables={"DEBUG": "true"})),
            ("On", lambda values: values.update(environment_variables={"DEBUG": "On"})),
            ("30", lambda values: values.update(environment_variables={"TIMEOUT": "30"})),
        ],
        ids=["region", "enum", "tag", "description", "true", "on", "number"],
    )
    def test_in_a_plan_a_value_elsewhere_or_a_switch_names_nothing(
        self,
        engine: HybridEngine,
        kind: str,
        name: str,
        change: Callable[[dict[str, Any]], None],
    ) -> None:
        plan, address = plan_entry(fixture_plan(), kind)

        def without_the_name(values: dict[str, Any]) -> None:
            if "environment_variables" in values:
                values["environment_variables"] = {"MEMORY_NAME": "elsewhere"}
            change(values)

        edit(plan, address, without_the_name)
        edit(plan, MEMORY, lambda values: values.update(name=name))

        assert path_targets(scan(engine, plan, plan=True), "memory.read") == {MEMORY}


# -- ACCESS-5 item 3 with a harness as the entry -----------------------------------------------


class TestAHarnessAsTheEntry:
    """The reverse cases of ``test_access_own_by_name`` that the review left unchecked."""

    @pytest.mark.parametrize(
        "environment",
        [{"MEMORY_NAME": "note"}, {"MEMORY_NAME": "notes-archive"}, {"MEMORY": "use notes"}],
        ids=["prefix", "longer", "substring"],
    )
    def test_a_value_that_is_not_the_whole_name_names_nothing(
        self, engine: HybridEngine, environment: dict[str, str]
    ) -> None:
        data = template(Notes=memory(), **agent("harness", READ, environment=environment))

        assert path_targets(scan(engine, data), "memory.read") == {"Notes"}

    def test_a_value_from_a_parameter_names_nothing(self, engine: HybridEngine) -> None:
        data = template(
            Notes=memory(), **agent("harness", READ, environment={"MEMORY": {"Ref": "Name"}})
        )
        data["Parameters"] = {"Name": {"Type": "String", "Default": "notes"}}

        assert path_targets(scan(engine, data), "memory.read") == {"Notes"}

    def test_a_value_under_a_condition_names_nothing(self, engine: HybridEngine) -> None:
        chosen = {"Fn::If": ["IsProd", "notes", "other"]}
        data = template(Notes=memory(), **agent("harness", READ, environment={"MEMORY": chosen}))
        data["Conditions"] = {"IsProd": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}

        assert path_targets(scan(engine, data), "memory.read") == {"Notes"}

    def test_a_value_built_by_join_is_read(self, engine: HybridEngine) -> None:
        joined = {"Fn::Join": ["", ["no", "tes"]]}
        data = template(Notes=memory(), **agent("harness", READ, environment={"MEMORY": joined}))

        assert path_targets(scan(engine, data), "memory.read") == set()

    def test_two_memories_that_state_the_name_are_neither_own(self, engine: HybridEngine) -> None:
        data = template(
            Notes=memory(),
            Copy=memory(),
            **agent("harness", READ, environment={"MEMORY_NAME": "notes"}),
        )

        assert path_targets(scan(engine, data), "memory.read") == {"Notes", "Copy"}

    def test_a_uri_that_names_another_repository_keeps_the_path(self, engine: HybridEngine) -> None:
        data = template(Images=repository("agents"), **agent("harness", PULL_ANY, uri=OTHER_URI))

        assert path_targets(scan(engine, data), "image.pull") == {"Images"}

    def test_another_agent_named_in_the_environment_is_never_own(
        self, engine: HybridEngine
    ) -> None:
        invoke = allow("bedrock-agentcore:InvokeAgentRuntime", sub(STACK + "runtime/*"))
        worker = runtime("WorkerRole")
        worker["Properties"]["AgentRuntimeName"] = "worker"
        data = template(
            WorkerRole=role(),
            Worker=worker,
            **agent("harness", invoke, environment={"WORKER": "worker"}),
        )

        assert "Worker" in path_targets(scan(engine, data), "runtime.invoke")


# -- The reason in the report -----------------------------------------------------------------


class TestTheReasonIsShown:
    def test_a_row_own_by_reference_carries_no_reason(self, engine: HybridEngine) -> None:
        # The runtime refers to its memory; an environment variable that also names it
        # adds nothing, and the row is written as it always was
        data = template(
            Notes=memory(),
            **agent(
                "runtime",
                READ,
                environment={"MEMORY_ID": {"Ref": "Notes"}, "MEMORY_NAME": "notes"},
            ),
        )
        row = rows(scan(engine, data), "memory.read")["Notes"]

        assert row.own and row.own_named_by == ()
        assert list(row.to_dict()) == [
            "capability",
            "target",
            "certainty",
            "role",
            "hops",
            "own",
            "threat_id",
        ]

    def test_a_row_own_by_a_literal_has_one_more_key(self) -> None:
        row = Reach(
            "memory.read",
            "Notes",
            ReachCertainty.DEFINITE,
            "Role",
            own=True,
            own_named_by=(*by_variable("MEMORY_NAME"), *BY_URI),
        )

        assert row.to_dict()["own_named_by"] == [
            {"by": "environment_variable", "name": "MEMORY_NAME"},
            {"by": "container_uri"},
        ]

    def test_a_row_of_unknown_certainty_says_why(self, engine: HybridEngine) -> None:
        # A role the agent may assume whose trust policy cannot be read: unknown reach,
        # listed with the reason all the same
        admin = role(allow("s3:GetObject", "*"), RoleName="admin")
        admin["Properties"]["AssumeRolePolicyDocument"] = {"Ref": "Trust"}
        data = template(
            Admin=admin,
            **agent("runtime", allow("sts:AssumeRole", "*"), environment={"TARGET_ROLE": "admin"}),
        )
        data["Parameters"] = {"Trust": {"Type": "String"}}
        # The agent's own role states its name: a role whose name AWS makes could be
        # named "admin" too (test_access_own_unknown_names)
        data["Resources"]["Role"]["Properties"]["RoleName"] = "agent-role"
        row = rows(scan(engine, data), "sts.assume")["Admin"]

        assert (row.certainty, row.own) == (ReachCertainty.UNKNOWN, True)
        assert row.own_named_by == by_variable("TARGET_ROLE")

    def test_an_external_repository_is_own_by_the_uri(self, engine: HybridEngine) -> None:
        uri = sub("${AWS::AccountId}.dkr.ecr.us-east-1.${AWS::URLSuffix}/assets:0123abcd")
        arn = sub("arn:${AWS::Partition}:ecr:us-east-1:${AWS::AccountId}:repository/assets")
        report = scan(engine, template(**agent("runtime", PULL_ANY, allow(PULL, arn), uri=uri)))

        (row,) = [row for row in rows(report, "image.pull").values() if row.own]
        assert row.own_named_by == BY_URI

    def test_markdown_says_why_where_the_notes_go(self, engine: HybridEngine) -> None:
        # A name the schema would refuse, which a parser still reads: escaped like the rest
        data = template(Notes=memory(), **agent("runtime", READ, environment={"A|`B": "notes"}))
        text = format_markdown(scan(engine, data))

        (line,) = [line for line in text.splitlines() if "memory.read" in line and "Notes" in line]
        assert line.endswith("| own resource, named by environment variable ``A\\|`B`` |")

    def test_markdown_names_the_container_uri(self, engine: HybridEngine) -> None:
        data = template(Images=repository("agents"), **agent("runtime", PULL_ANY))
        text = format_markdown(scan(engine, data))

        (line,) = [line for line in text.splitlines() if "image.pull" in line and "Images" in line]
        assert line.endswith("| own resource, named by the container URI |")


class TestTheFixtureOwnByName:
    """The fixture shows the reason in each of its three forms."""

    FORMS: Mapping[str, tuple[str, str, str]] = {
        "template.json": (
            "ConciergeAgentRuntime7E1F3A95",
            "ConciergeAgentRepository1F3C9A7B",
            "ConciergeAgentMemory5D2E8B41",
        ),
        "template.yml": ("ConciergeRuntime", "ConciergeRepository", "ConciergeMemory"),
        "plan.json": (RUNTIME, REPOSITORY, MEMORY),
    }

    @pytest.mark.parametrize("form", sorted(FORMS))
    def test_each_form_says_why(self, form: str) -> None:
        agent_address, repository_address, memory_address = self.FORMS[form]
        data = scan_file(OWN_BY_NAME / form)

        (radius,) = data["agent_blast_radius"]
        assert radius["agent"] == agent_address
        reasons = {row["target"]: row.get("own_named_by") for row in radius["reach"]}
        assert reasons == {
            repository_address: [{"by": "container_uri"}],
            memory_address: [{"by": "environment_variable", "name": "MEMORY_NAME"}],
        }


def scan_file(path: Path) -> dict[str, Any]:
    """The JSON report of a scan of a file, as ``threatcode scan FILE --format json`` writes it."""
    from click.testing import CliRunner

    from threatcode.cli import cli

    result = CliRunner().invoke(
        cli, ["scan", str(path), "--no-llm", "--format", "json", "--fail-on", "none"]
    )
    found: dict[str, Any] = json.loads(result.stdout)
    # Under --fail-on none findings do not gate: 0, and never an input error
    assert result.exit_code == 0, (found["coverage"]["errors"], result.output)
    return found


# -- The paths, against the vendored schema ---------------------------------------------------

_ENTRY_TYPES = {
    kind.value: model.resource_type(model.Kind(kind.value)).cloudformation for kind in EntryKind
}


def _schema(type_name: str) -> dict[str, Any]:
    name = type_name.lower().replace("::", "-")
    found: dict[str, Any] = json.loads(snapshots.read_snapshot_file(f"cloudformation/{name}.json"))
    return found


def _paths_to(schema: Mapping[str, Any], wanted: str) -> Iterator[tuple[str, ...]]:
    """Every property path of a schema that ends in a property named ``wanted``."""
    definitions = schema.get("definitions", {})

    def walk(node: Any, path: tuple[str, ...], seen: frozenset[str]) -> Iterator[tuple[str, ...]]:
        if not isinstance(node, dict):
            return
        ref = node.get("$ref")
        if isinstance(ref, str):
            name = ref.rsplit("/", 1)[-1]
            if name not in seen:
                yield from walk(definitions.get(name), path, seen | {name})
            return
        for keyword in ("oneOf", "anyOf", "allOf"):
            for branch in node.get(keyword, ()):
                yield from walk(branch, path, seen)
        if isinstance(node.get("items"), dict):
            yield from walk(node["items"], path, seen)
        for key, child in node.get("properties", {}).items():
            if key == wanted:
                yield (*path, key)
            yield from walk(child, (*path, key), seen)

    yield from walk(schema, (), frozenset())


class TestThePathsAreTheSchemas:
    @pytest.mark.parametrize("kind", sorted(_ENTRY_TYPES))
    def test_every_uri_and_environment_of_an_entry_is_in_the_table(self, kind: str) -> None:
        """A new entry kind, or a moved property, fails here rather than being read loosely."""
        schema = _schema(_ENTRY_TYPES[kind])
        uris = set(_paths_to(schema, "ContainerUri"))
        environments = set(_paths_to(schema, "EnvironmentVariables"))
        stated = ENTRY_CONFIGURATION.get(kind, {}).get(tc_facts.Dialect.CLOUDFORMATION)

        if stated is None:
            assert (uris, environments) == (set(), set())
        else:
            assert uris == {stated.container_uri}
            assert environments == {stated.environment}

    @pytest.mark.parametrize("kind", sorted(ENTRY_CONFIGURATION))
    def test_the_template_paths_are_a_string_and_a_map_of_strings(self, kind: str) -> None:
        type_name = _ENTRY_TYPES[kind]
        stated = ENTRY_CONFIGURATION[kind][tc_facts.Dialect.CLOUDFORMATION]
        uri = snapshots.property_info(type_name, stated.container_uri)
        values = snapshots.property_info(type_name, (*stated.environment, "*"))

        assert uri is not None and uri.types == ("string",)
        assert values is not None and values.types == ("string",)

    @pytest.mark.parametrize("kind", sorted(ENTRY_CONFIGURATION))
    def test_the_plan_paths_spell_the_template_paths(self, kind: str) -> None:
        """No Terraform provider schema is vendored: the provider names each argument
        after the CloudFormation property, and the recorded plans hold the blocks."""
        stated = ENTRY_CONFIGURATION[kind]
        template_paths = stated[tc_facts.Dialect.CLOUDFORMATION]
        plan_paths = stated[tc_facts.Dialect.TERRAFORM]

        assert [_snake(part) for part in template_paths.environment] == list(plan_paths.environment)
        artifact, *rest = template_paths.container_uri
        plan_artifact = "agent_runtime_artifact" if kind == "runtime" else _snake(artifact)
        assert plan_paths.container_uri == (
            plan_artifact,
            "0",
            *(part for name in rest[:-1] for part in (_snake(name), "0")),
            _snake(rest[-1]),
        )

    @pytest.mark.parametrize(
        ("kind", "fixture", "address"),
        [
            ("runtime", "own_by_name", RUNTIME),
            ("harness", "harness", "aws_bedrockagentcore_harness.research"),
        ],
    )
    def test_a_recorded_plan_has_the_plan_paths(
        self, kind: str, fixture: str, address: str
    ) -> None:
        plan = json.loads((FIXTURES / fixture / "plan.json").read_text(encoding="utf-8"))
        (change,) = [c for c in plan["resource_changes"] if c["address"] == address]
        stated = ENTRY_CONFIGURATION[kind][tc_facts.Dialect.TERRAFORM]
        known = {**change["change"]["after_unknown"], **change["change"]["after"]}

        assert stated.environment[0] in known
        assert stated.container_uri[0] in known

    def test_the_runtime_plan_holds_the_uri_at_its_path(self) -> None:
        graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(fixture_plan()))
        node = only_scope(graph).get_node(RUNTIME)
        assert node is not None

        (found,) = access_adapters.container_repositories(node, only_scope(graph))
        assert "".join(found.repository) == "agents/concierge"


def _snake(name: str) -> str:
    return "".join(f"_{c.lower()}" if c.isupper() else c for c in name).lstrip("_")

"""The agent's own target, named by a literal value of its own configuration.

The labelling study of the corpus found path findings into a resource the agent's own
configuration names by text, reported as "a resource that is not its own": the memory
whose name a runtime is given in an environment variable, and the repository its
container URI pulls its image from (for a CDK app the assets repository, named by a
literal ARN). ``access.own_targets`` and ``access.Ownership`` now count those as the
entry's own, deliberately narrowly: an exact, whole value, one target of the kind
stating that name, never a description, a tag, a policy document, a parameter, a
substring, or another agent. Each reverse case below must keep its path finding.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import (
    PULL,
    STACK,
    TOKEN,
    allow,
    memory,
    paths,
    reach,
    repository,
    role,
    runtime,
    scan,
    sub,
    template,
)
from threatcode.agentcore import access_adapters, model, snapshots
from threatcode.agentcore.access_adapters import (
    ImageRepository,
    repository_of_arn,
    repository_of_uri,
)
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam.policy import PolicyValue
from threatcode.iam.roles import parameter_segment, pseudo_parameter_segment

READ = allow("bedrock-agentcore:GetEvent", sub(STACK + "memory/*"))
PULL_ANY = allow(PULL, "*")
URI = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents:latest"
ACCOUNT = pseudo_parameter_segment("AWS::AccountId")
REGION = pseudo_parameter_segment("AWS::Region")
SUFFIX = pseudo_parameter_segment("AWS::URLSuffix")
PARTITION = pseudo_parameter_segment("AWS::Partition")
ASSETS = "cdk-hnb659fds-container-assets-"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def agent(*statements: dict[str, Any], uri: object = URI, **properties: Any) -> Any:
    """A runtime that runs as a role of its own, holding ``statements``."""
    stated = runtime("Role", **properties.pop("environment", {}))
    stated["Properties"]["AgentRuntimeArtifact"]["ContainerConfiguration"]["ContainerUri"] = uri
    stated["Properties"].update(properties)
    return {"Role": role(*statements, TOKEN), "Agent": stated}


def memory_paths(engine: HybridEngine, data: dict[str, Any]) -> set[tuple[str, str]]:
    return {
        (target, capability)
        for _, target, capability, _, _ in paths(scan(engine, data))
        if capability.startswith("memory.")
    }


def pull_paths(engine: HybridEngine, data: dict[str, Any]) -> set[str]:
    return {
        target
        for _, target, capability, _, _ in paths(scan(engine, data))
        if capability == "image.pull"
    }


class TestAMemoryNamedInTheEnvironment:
    def test_is_the_agents_own(self, engine: HybridEngine) -> None:
        data = template(Notes=memory(), **agent(READ, environment={"MEMORY_NAME": "notes"}))
        report = scan(engine, data)

        assert memory_paths(engine, data) == set()
        assert ("memory.read", "Notes", "definite", True) in reach(report, "Agent")

    @pytest.mark.parametrize(
        "environment",
        [
            # A prefix of the name, and the name with more after it
            {"MEMORY_NAME": "note"},
            {"MEMORY_NAME": "notes-archive"},
            {"MEMORY_NAME": "notes "},
            # The name inside a longer value
            {"MEMORY": "use notes"},
        ],
        ids=["prefix", "longer", "trailing-space", "substring"],
    )
    def test_a_value_that_is_not_the_whole_name_names_nothing(
        self, engine: HybridEngine, environment: dict[str, str]
    ) -> None:
        data = template(Notes=memory(), **agent(READ, environment=environment))

        assert memory_paths(engine, data) == {("Notes", "memory.read")}

    def test_the_name_in_a_description_or_a_tag_names_nothing(self, engine: HybridEngine) -> None:
        data = template(
            Notes=memory(),
            **agent(
                READ,
                Description="notes",
                Tags={"memory": "notes"},
            ),
        )

        assert memory_paths(engine, data) == {("Notes", "memory.read")}

    def test_the_agents_own_name_names_nothing(self, engine: HybridEngine) -> None:
        # The entry's name identifies the entry: a memory of the same name is not its own
        data = template(Notes=memory(), **agent(READ, AgentRuntimeName="notes"))

        assert memory_paths(engine, data) == {("Notes", "memory.read")}

    def test_a_value_from_a_parameter_names_nothing(self, engine: HybridEngine) -> None:
        data = template(Notes=memory(), **agent(READ, environment={"MEMORY": {"Ref": "Name"}}))
        data["Parameters"] = {"Name": {"Type": "String", "Default": "notes"}}

        assert memory_paths(engine, data) == {("Notes", "memory.read")}

    def test_a_value_under_a_condition_names_nothing(self, engine: HybridEngine) -> None:
        chosen = {"Fn::If": ["IsProd", "notes", "other"]}
        data = template(Notes=memory(), **agent(READ, environment={"MEMORY": chosen}))
        data["Conditions"] = {"IsProd": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}

        assert memory_paths(engine, data) == {("Notes", "memory.read")}

    def test_two_memories_that_state_the_name_are_neither_own(self, engine: HybridEngine) -> None:
        data = template(
            Notes=memory(),
            Copy=memory(),
            **agent(READ, environment={"MEMORY_NAME": "notes"}),
        )

        assert memory_paths(engine, data) == {("Notes", "memory.read"), ("Copy", "memory.read")}


class TestAnotherAgentIsNeverOwn:
    def test_a_runtime_named_in_the_environment_of_another(self, engine: HybridEngine) -> None:
        invoke = allow("bedrock-agentcore:InvokeAgentRuntime", sub(STACK + "runtime/*"))
        worker = runtime("WorkerRole")
        worker["Properties"]["AgentRuntimeName"] = "worker"
        data = template(
            WorkerRole=role(),
            Worker=worker,
            **agent(invoke, environment={"WORKER": "worker"}),
        )

        assert ("Agent", "Worker", "runtime.invoke") in {
            (entry, target, capability)
            for entry, target, capability, _, _ in paths(scan(engine, data))
        }


class TestTheRepositoryOfTheImage:
    def test_a_repository_of_the_input_is_the_agents_own(self, engine: HybridEngine) -> None:
        data = template(Images=repository("agents"), **agent(PULL_ANY))
        report = scan(engine, data)

        assert pull_paths(engine, data) == set()
        assert ("image.pull", "Images", "definite", True) in reach(report, "Agent")

    @pytest.mark.parametrize(
        "uri",
        [
            "123456789012.dkr.ecr.us-east-1.amazonaws.com/other:latest",
            "123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:latest",
            "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents-x:latest",
            "123456789012.dkr.ecr.us-east-1.amazonaws.com/team/agents:latest",
            {"Fn::Sub": "123456789012.dkr.ecr.us-east-1.amazonaws.com/${Name}:latest"},
        ],
        ids=["another", "prefix", "longer", "namespace", "parameter"],
    )
    def test_a_uri_that_names_another_repository_keeps_the_path(
        self, engine: HybridEngine, uri: object
    ) -> None:
        data = template(Images=repository("agents"), **agent(PULL_ANY, uri=uri))
        data["Parameters"] = {"Name": {"Type": "String", "Default": "agents"}}

        assert pull_paths(engine, data) == {"Images"}

    def test_two_repositories_that_state_the_name_are_neither_own(
        self, engine: HybridEngine
    ) -> None:
        data = template(Images=repository("agents"), Copy=repository("agents"), **agent(PULL_ANY))

        assert pull_paths(engine, data) == {"Images", "Copy"}

    def test_the_cdk_assets_repository_named_by_a_literal_arn(self, engine: HybridEngine) -> None:
        # The shape of six corpus paths: a URI of pseudo parameters and text, and a pull
        # grant on the repository by its ARN, which is no node of the input
        uri = sub(
            "${AWS::AccountId}.dkr.ecr.us-east-1.${AWS::URLSuffix}/"
            + ASSETS
            + "${AWS::AccountId}-us-east-1:0123abcd"
        )
        arn = sub(
            "arn:${AWS::Partition}:ecr:us-east-1:${AWS::AccountId}:repository/"
            + ASSETS
            + "${AWS::AccountId}-us-east-1"
        )
        report = scan(engine, template(**agent(PULL_ANY, allow(PULL, arn), uri=uri)))

        assert {path for path in paths(report) if path[2] == "image.pull"} == set()
        (row,) = [row for row in reach(report, "Agent") if row[0] == "image.pull"]
        assert row[2:] == ("definite", True)

    @pytest.mark.parametrize(
        "arn",
        [
            # Another account, by text where the URI has the pseudo parameter
            "arn:${AWS::Partition}:ecr:us-east-1:123456789012:repository/"
            + ASSETS
            + "${AWS::AccountId}-us-east-1",
            # Another Region
            "arn:${AWS::Partition}:ecr:eu-west-1:${AWS::AccountId}:repository/"
            + ASSETS
            + "${AWS::AccountId}-us-east-1",
            # Another name
            "arn:${AWS::Partition}:ecr:us-east-1:${AWS::AccountId}:repository/"
            + ASSETS
            + "${AWS::AccountId}-eu-west-1",
        ],
        ids=["account", "region", "name"],
    )
    def test_a_literal_arn_of_another_repository_keeps_the_path(
        self, engine: HybridEngine, arn: str
    ) -> None:
        uri = sub(
            "${AWS::AccountId}.dkr.ecr.us-east-1.${AWS::URLSuffix}/"
            + ASSETS
            + "${AWS::AccountId}-us-east-1:0123abcd"
        )
        report = scan(engine, template(**agent(PULL_ANY, allow(PULL, sub(arn)), uri=uri)))

        assert len({path for path in paths(report) if path[2] == "image.pull"}) == 1


class TestReadingAContainerUri:
    @pytest.mark.parametrize(
        ("uri", "repository"),
        [
            ("1.dkr.ecr.us-east-1.amazonaws.com/agents", "agents"),
            ("1.dkr.ecr.us-east-1.amazonaws.com/agents:v1", "agents"),
            ("1.dkr.ecr.us-east-1.amazonaws.com/agents@sha256:00ff", "agents"),
            ("1.dkr.ecr.us-east-1.amazonaws.com/team/agents:v1", "team/agents"),
            ("1.dkr.ecr.cn-north-1.amazonaws.com.cn/agents", "agents"),
        ],
    )
    def test_the_repository_part(self, uri: str, repository: str) -> None:
        found = repository_of_uri(PolicyValue.known(uri))

        assert found == ImageRepository(tuple(repository), ("1",), tuple(uri.split(".")[3]))

    @pytest.mark.parametrize(
        "uri",
        [
            "public.ecr.aws/agents:latest",
            "docker.io/library/agents:latest",
            "1.dkr-ecr-fips.us-east-1.amazonaws.com/agents",
            "1.dkr.ecr.us-east-1.amazonaws.com/",
            "1.dkr.ecr.us-east-1.amazonaws.com/:latest",
            "agents:latest",
        ],
    )
    def test_what_is_no_ecr_image_uri(self, uri: str) -> None:
        assert repository_of_uri(PolicyValue.known(uri)) is None

    def test_a_pseudo_parameter_is_one_part(self) -> None:
        uri = PolicyValue.of(ACCOUNT, ".dkr.ecr.", REGION, ".", SUFFIX, "/a-", ACCOUNT, ":t")
        found = repository_of_uri(uri)

        assert found is not None
        assert found.repository == ("a", "-", ACCOUNT.ref)
        assert (found.account, found.region) == ((ACCOUNT.ref,), (REGION.ref,))

    def test_a_value_with_a_parameter_is_not_read(self) -> None:
        uri = PolicyValue.of("1.dkr.ecr.us-east-1.amazonaws.com/", parameter_segment("Name"))

        assert repository_of_uri(uri) is None

    def test_a_pseudo_parameter_equals_only_itself(self) -> None:
        arn = repository_of_arn(PolicyValue.of("arn:aws:ecr:us-east-1:", ACCOUNT, ":repository/a"))
        texted = repository_of_arn(PolicyValue.known("arn:aws:ecr:us-east-1:1:repository/a"))
        unstated = ImageRepository(tuple("a"))

        assert arn is not None and texted is not None
        assert not arn.is_named_by(texted)
        assert arn.is_named_by(unstated) and unstated.is_named_by(texted)

    @pytest.mark.parametrize(
        "arn",
        [
            "arn:aws:ecr:us-east-1:1:repository/",
            "arn:aws:ecr:us-east-1:1:registry/a",
            "arn:aws:s3:::repository/a",
            "arn:aws:ecr:us-east-1:1:repository/a:b",
        ],
    )
    def test_what_is_no_repository_arn(self, arn: str) -> None:
        assert repository_of_arn(PolicyValue.known(arn)) is None


class TestTheNameOfAKind:
    @pytest.mark.parametrize("kind", sorted(access_adapters.NAMED_ID_PROPERTIES))
    def test_the_name_property_is_one_the_vendored_schema_has(self, kind: str) -> None:
        resource_type = model.resource_type(model.Kind(kind)).cloudformation
        template_name, _ = access_adapters.NAMED_ID_PROPERTIES[kind]

        assert snapshots.property_info(resource_type, template_name) is not None

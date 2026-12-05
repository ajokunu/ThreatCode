"""What is a finding and what is not, on small templates through the whole engine.

The other tests of the access analysis run on stand-ins (``test_access_fakes``) or on
the fixtures. The ones here are written for single decisions of the analysis, each as
a CloudFormation template of a few resources that goes through the real parser, the
graph with its role pass, and the engine with the real capability catalog and the real
ARN bindings. Nothing is stood in for, so a decision cannot hold here because a fake
writes an ARN the way the test wants it.

``template`` and the functions beside it write the resources; ``scan`` runs the engine;
``paths``, ``unscoped`` and ``reach`` say what a report holds.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from tests.test_agentcore.scope_support import only_scope
from threatcode import iam
from threatcode.agentcore import (
    access,
    access_adapters,
    access_catalog,
    access_reach,
    capabilities,
    snapshots,
)
from threatcode.agentcore.access import Relation
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam.policy import Known, PolicyValue
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import ThreatReport
from threatcode.models.threat import UNSCOPED_GRANT_RULE_PREFIX, AssumptionKind, ReachCertainty
from threatcode.parsers.cloudformation import CloudFormationParser

AGENTCORE = "bedrock-agentcore.amazonaws.com"
# The start of an AgentCore ARN of the stack, as a template writes it
STACK = "arn:${AWS::Partition}:bedrock-agentcore:${AWS::Region}:${AWS::AccountId}:"
DEFINITE, CONDITIONAL, UNKNOWN = "definite", "conditional", "unknown"

Resource = dict[str, Any]


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    """One engine for the module: loading the built-in rules is most of a scan's cost."""
    return HybridEngine()


# -- Writing a template ------------------------------------------------------------------------


def sub(text: str) -> dict[str, str]:
    return {"Fn::Sub": text}


def get_att(resource: str, attribute: str) -> dict[str, list[str]]:
    return {"Fn::GetAtt": [resource, attribute]}


def ref(resource: str) -> dict[str, str]:
    return {"Ref": resource}


def allow(actions: str | list[str], resources: object, **more: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": actions, "Resource": resources, **more}


def deny(actions: str | list[str], resources: object, **more: Any) -> dict[str, Any]:
    return {"Effect": "Deny", "Action": actions, "Resource": resources, **more}


def trusting(service: str) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }


def role(*statements: dict[str, Any], service: str = AGENTCORE, **properties: Any) -> Resource:
    """A role the service can assume, with one inline policy of ``statements``."""
    stated: dict[str, Any] = {"AssumeRolePolicyDocument": trusting(service), **properties}
    if statements:
        stated["Policies"] = [
            {
                "PolicyName": "access",
                "PolicyDocument": {"Version": "2012-10-17", "Statement": list(statements)},
            }
        ]
    return {"Type": "AWS::IAM::Role", "Properties": stated}


def runtime(role_name: str, **environment: Any) -> Resource:
    """A runtime that runs as a role; ``environment`` is what its container is told."""
    properties: dict[str, Any] = {
        "AgentRuntimeName": "agent",
        "RoleArn": get_att(role_name, "Arn"),
        "AgentRuntimeArtifact": {
            "ContainerConfiguration": {
                "ContainerUri": "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents:latest"
            }
        },
        "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
    }
    if environment:
        properties["EnvironmentVariables"] = environment
    return {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": properties}


def memory() -> Resource:
    return {
        "Type": "AWS::BedrockAgentCore::Memory",
        "Properties": {"Name": "notes", "EventExpiryDuration": 30},
    }


def secret(name: str = "service/credentials") -> Resource:
    return {"Type": "AWS::SecretsManager::Secret", "Properties": {"Name": name}}


def bucket(name: str = "") -> Resource:
    stated: Resource = {"Type": "AWS::S3::Bucket"}
    if name:
        stated["Properties"] = {"BucketName": name}
    return stated


def template(**resources: Resource) -> dict[str, Any]:
    return {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}


# -- Reading a report --------------------------------------------------------------------------


def scan(engine: HybridEngine, data: dict[str, Any]) -> ThreatReport:
    graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data))
    return engine.analyze(graph, input_file="template.json")


def paths(report: ThreatReport) -> set[tuple[str, str, str, int, str]]:
    """The path findings: entry, target, capability, number of hops and certainty."""
    return {
        (
            threat.agent_path.entry,
            threat.agent_path.target,
            threat.agent_path.capability,
            len(threat.agent_path.hops),
            threat.agent_path.certainty.value,
        )
        for threat in report.threats
        if threat.agent_path is not None
    }


def unscoped(report: ThreatReport) -> set[tuple[str, str, str]]:
    """The role-level findings: role, capability and certainty."""
    return {
        (threat.resource_address, threat.metadata["capability"], threat.metadata["certainty"])
        for threat in report.threats
        if threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX)
    }


def reach(report: ThreatReport, agent: str) -> set[tuple[str, str, str, bool]]:
    """The blast radius of an agent: capability, target, certainty and whether it is own."""
    (radius,) = [entry for entry in report.agent_blast_radius if entry.agent == agent]
    return {(row.capability, row.target, row.certainty.value, row.own) for row in radius.reach}


def with_further(action: str) -> list[str]:
    """``action`` and what the service reference lists beside it that the catalog asks for."""
    return [action, *(item.further for item in capabilities.second_permissions(action))]


# -- Whose a target is (review finding F10) ------------------------------------------------------

RUNTIMES = sub(STACK + "runtime/*")
ON_A_RUNTIME = [
    "bedrock-agentcore:InvokeAgentRuntime",
    "bedrock-agentcore:InvokeAgentRuntimeCommand",
    "bedrock-agentcore:UpdateAgentRuntime",
]
# What the service reference lists beside them, held where a test needs them definite
BESIDE_A_RUNTIME = [
    allow("bedrock-agentcore:InvokeAgentRuntimeForUser", RUNTIMES),
    allow("bedrock-agentcore:PassCapacityProvider", "*"),
]


class TestAnotherAgentIsNeverOwn:
    """A coordinator that names a worker runtime does not own it (orchestrator decision 2)."""

    @staticmethod
    def coordinator(*statements: dict[str, Any]) -> dict[str, Any]:
        return template(
            Secret=secret(),
            WorkerRole=role(allow("secretsmanager:GetSecretValue", ref("Secret"))),
            Worker=runtime("WorkerRole"),
            CoordinatorRole=role(*statements),
            Coordinator=runtime("CoordinatorRole", WORKER_ARN=get_att("Worker", "AgentRuntimeArn")),
        )

    def test_a_command_in_the_worker_it_names_is_a_finding_in_its_own_right(
        self, engine: HybridEngine
    ) -> None:
        report = scan(
            engine,
            self.coordinator(
                allow(ON_A_RUNTIME, RUNTIMES), allow("iam:PassRole", "*"), *BESIDE_A_RUNTIME
            ),
        )

        assert paths(report) == {
            ("Coordinator", "Worker", "runtime.exec", 1, DEFINITE),
            ("Coordinator", "Worker", "runtime.invoke", 1, DEFINITE),
            ("Coordinator", "Worker", "control.tamper", 1, DEFINITE),
            ("Coordinator", "Secret", "secrets.read", 2, DEFINITE),
        }

    def test_changing_the_worker_is_tampering_and_never_self_modification(
        self, engine: HybridEngine
    ) -> None:
        report = scan(
            engine,
            self.coordinator(
                allow(ON_A_RUNTIME, RUNTIMES), allow("iam:PassRole", "*"), *BESIDE_A_RUNTIME
            ),
        )

        reached = reach(report, "Coordinator")
        assert ("control.tamper", "Worker", DEFINITE, False) in reached
        assert ("control.self_modify", "Coordinator", DEFINITE, True) in reached
        assert not {row for row in reached if row[:2] == ("control.self_modify", "Worker")}
        assert not {row for row in reached if row[1] == "Worker" and row[3]}

    def test_a_grant_written_for_exactly_the_worker_stays_inventory(
        self, engine: HybridEngine
    ) -> None:
        worker = get_att("Worker", "AgentRuntimeArn")
        report = scan(
            engine,
            self.coordinator(
                allow(
                    [
                        "bedrock-agentcore:InvokeAgentRuntime",
                        "bedrock-agentcore:InvokeAgentRuntimeForUser",
                    ],
                    [worker, sub("${Worker.AgentRuntimeArn}/*")],
                )
            ),
        )

        # Not its own, and still no finding: someone gave this agent this worker to call
        assert paths(report) == set()
        assert ("runtime.invoke", "Worker", DEFINITE, False) in reach(report, "Coordinator")

    def test_what_it_names_that_is_no_agent_is_still_its_own(self, engine: HybridEngine) -> None:
        memories = sub(STACK + "memory/*")
        report = scan(
            engine,
            template(
                Notes=memory(),
                Role=role(allow("bedrock-agentcore:GetEvent", memories)),
                Agent=runtime("Role", MEMORY_ID=get_att("Notes", "MemoryId")),
            ),
        )

        # The other direction: a wildcard that reaches the memory the agent names is no path
        assert paths(report) == set()
        assert ("memory.read", "Notes", DEFINITE, True) in reach(report, "Agent")
        assert unscoped(report) == {("Role", "memory.read", DEFINITE)}


# -- What a wildcard can name (review findings F1 and F6) ----------------------------------------
#
# The role-level finding is raised for a capability only when the pattern can name a
# resource the capability applies to, in every place the capability asks on. The grid
# below holds the analysis to an oracle that knows nothing of the matcher: each pattern
# is turned into a regular expression and tried on one written-out ARN per place.

CATALOG = access_catalog.adapted()
CAPABILITIES = {item.id: item for item in CATALOG.capabilities()}
SAMPLE_NAME = "sample-0123456789"
PARTITION = "pseudo:AWS::Partition"
SAMPLE_PLACE = {
    PARTITION: "aws",
    "pseudo:AWS::Region": "us-east-1",
    "pseudo:AWS::AccountId": "123456789012",
}


def written(value: PolicyValue, name: str = SAMPLE_NAME, place: str | None = None) -> str:
    """A value with its references written out: a sample ARN, or with ``*`` a glob.

    ``place`` stands for the region and the account; the partition is always ``aws``.
    """
    parts = []
    for segment in value.segments:
        if isinstance(segment, Known):
            parts.append(segment.text)
        elif segment.ref in SAMPLE_PLACE:
            sample = SAMPLE_PLACE[segment.ref]
            parts.append(sample if place is None or segment.ref == PARTITION else place)
        else:
            parts.append(name)
    return "".join(parts)


def asked_on(capability: access.Capability, kind: str) -> list[PolicyValue]:
    """The ARN of an unnamed resource of a kind, in every place the capability asks on."""
    probe = capability.probe(kind)
    assert probe is not None
    found = []
    for place in capability.places(kind):
        if place.relation is Relation.ITSELF:
            found.append(probe)
        elif place.relation is Relation.UNDER:
            assert place.suffix is not None
            found.append(PolicyValue((*probe.segments, *place.suffix.segments)))
        else:
            above = access_adapters.cut_above(probe, place.keep)
            assert above is not None
            found.append(above)
    return found


def matches(glob: str, text: str) -> bool:
    """Whether an IAM glob matches text: ``*`` is any run, ``?`` any one character."""
    pattern = "".join(
        ".*" if char == "*" else "." if char == "?" else re.escape(char) for char in glob
    )
    return re.fullmatch(pattern, text, re.DOTALL) is not None


def held_through(glob: str) -> set[str]:
    """The capabilities a role with every action on ``glob`` holds on unnamed resources."""
    found = set()
    for capability in CATALOG.capabilities():
        # What it needs beside its target: one way of it, every requirement of the way
        beside = any(
            all(
                all(matches(glob, written(resource)) for resource in requirement.resources)
                for requirement in way
            )
            for way in capability.ways or ((),)
        )
        on_a_kind = any(
            all(matches(glob, written(form)) for form in asked_on(capability, kind))
            for kind in capability.target_kinds
        )
        if beside and on_a_kind:
            found.add(capability.id)
    return found


def whole_kind_globs() -> list[str]:
    """For the ARN form of every kind of the catalog: every resource of that form.

    Each form with ``*`` for the region, the account and every name, and for a form
    that lies under another also the glob of everything under the one above.
    """
    found: dict[str, None] = {}
    for capability in CATALOG.capabilities():
        for kind in capability.target_kinds:
            probe = capability.probe(kind)
            assert probe is not None
            glob = written(probe, "*", "*")
            found.setdefault(glob)
            first = glob.index("*", glob.index("/") if "/" in glob else 0)
            found.setdefault(glob[: first + 1])
    return sorted(found)


def agent_with_every_action_on(resource: object) -> dict[str, Any]:
    return template(Role=role(allow("*", resource)), Agent=runtime("Role"))


def held(report: ThreatReport) -> dict[str, str]:
    """The capabilities of the role-level findings, each with its certainty."""
    return {capability: certainty for _, capability, certainty in unscoped(report)}


class TestWhatAWildcardCanName:
    def test_the_oracle_knows_the_reviewed_case(self) -> None:
        # The reproduction of the review: every AgentCore action on gateways only
        gateways = "arn:aws:bedrock-agentcore:*:*:gateway/*"

        assert held_through(gateways) == {"gateway.invoke", "control.tamper", "control.self_modify"}
        assert "memory.read" in held_through("arn:aws:bedrock-agentcore:*:*:memory/*")
        assert held_through("*") == set(CAPABILITIES)

    # A pattern for what lies under a resource also fits a resource of the kind above
    # whose name holds a slash, and the analysis does not know which characters a name
    # can hold. There the question is not decided: the finding stays and is conditional.
    UNDER_A_KIND = {
        "arn:aws:bedrock-agentcore:*:*:policy-engine/*/policy/*": {
            "control.tamper",
            "control.self_modify",
        },
        "arn:aws:bedrock-agentcore:*:*:workload-identity-directory/*/workload-identity/*": {
            "identity.mint_user_token"
        },
    }

    @pytest.mark.parametrize("glob", whole_kind_globs())
    def test_a_pattern_of_one_kind_holds_the_capabilities_of_that_kind_and_no_other(
        self, engine: HybridEngine, glob: str
    ) -> None:
        report = scan(engine, agent_with_every_action_on(glob))

        found = held(report)
        proven = held_through(glob)
        undecided = self.UNDER_A_KIND.get(glob, set())
        assert set(found) == proven | undecided
        assert {found[capability] for capability in undecided - proven} <= {CONDITIONAL}
        assert paths(report) == set()

    def test_the_grid_covers_every_kind_of_the_catalog(self) -> None:
        globs = whole_kind_globs()
        kinds = {kind for item in CATALOG.capabilities() for kind in item.target_kinds}

        assert len(kinds) == 19 and len(globs) >= len(kinds)
        assert set(self.UNDER_A_KIND) <= set(globs)
        # Every capability is held through the pattern of one of its own kinds, or needs
        # something beside its target that no pattern of one kind grants
        held_somewhere = set().union(*(held_through(glob) for glob in globs))
        beside = {item.id for item in CATALOG.capabilities() if any(item.ways)}
        assert held_somewhere | beside == set(CAPABILITIES)
        assert {"memory.read", "runtime.exec", "secrets.read", "data.read"} <= held_somewhere

    @pytest.mark.parametrize("glob", ["*", "arn:aws:*", "arn:aws:bedrock-agentcore:*"])
    def test_a_wildcard_that_runs_across_colons_reaches_every_kind_it_covers(
        self, engine: HybridEngine, glob: str
    ) -> None:
        report = scan(engine, agent_with_every_action_on(glob))

        assert set(held(report)) == held_through(glob)
        assert held(report)["memory.read"] == held(report)["runtime.exec"] == DEFINITE

    def test_a_wildcard_for_some_regions_holds_where_the_stack_is_in_one_of_them(
        self, engine: HybridEngine
    ) -> None:
        found = held(scan(engine, agent_with_every_action_on("arn:aws:bedrock-agentcore:us-*")))

        assert found["memory.read"] == found["runtime.exec"] == CONDITIONAL
        assert not {"secrets.read", "data.read", "sts.assume"} & set(found)

    def test_every_capability_is_held_through_a_star(self, engine: HybridEngine) -> None:
        found = held(scan(engine, agent_with_every_action_on("*")))

        assert set(found) == set(CAPABILITIES)
        # Assuming a role needs its trust policy as well, which no wildcard shows
        assert {name for name, certainty in found.items() if certainty != DEFINITE} == {
            "sts.assume"
        }

    def test_the_reviewed_case_end_to_end(self, engine: HybridEngine) -> None:
        gateways = sub("arn:${AWS::Partition}:bedrock-agentcore:*:*:gateway/*")
        report = scan(
            engine,
            template(
                Notes=memory(),
                Role=role(allow("bedrock-agentcore:*", gateways)),
                Agent=runtime("Role"),
            ),
        )

        assert held(report) == {
            "gateway.invoke": DEFINITE,
            "control.tamper": DEFINITE,
            "control.self_modify": DEFINITE,
        }
        assert paths(report) == set()
        assert reach(report, "Agent") == set()

    def test_a_pattern_written_with_the_place_of_the_stack_says_the_same(
        self, engine: HybridEngine
    ) -> None:
        for resource in ("memory/*", "gateway/*", "runtime/*"):
            typed = f"arn:aws:bedrock-agentcore:*:*:{resource}"
            by_text = held(scan(engine, agent_with_every_action_on(typed)))
            by_reference = held(scan(engine, agent_with_every_action_on(sub(STACK + resource))))
            in_one_account = held(
                scan(
                    engine,
                    agent_with_every_action_on(
                        f"arn:aws:bedrock-agentcore:eu-west-1:111122223333:{resource}"
                    ),
                )
            )

            assert by_text == by_reference == in_one_account, resource
            assert set(by_text.values()) <= {DEFINITE, CONDITIONAL}

    @pytest.mark.parametrize(
        ("resource", "decided"),
        [
            # A name with a slash in it: which types of resource allow one is not known
            ("arn:aws:secretsmanager:*:*:secret:prod/*", {"secrets.read"}),
            # Text the input does not state where the type of the resource stands
            (
                sub("arn:${AWS::Partition}:bedrock-agentcore:*:*:${AWS::StackName}/*"),
                {"memory.read", "gateway.invoke", "runtime.invoke", "payments.process"},
            ),
            # No ARN at all: the matcher cannot rule a resource out
            ("*-prod-*", {"memory.read", "secrets.read", "data.read", "sts.assume"}),
        ],
        ids=["name-with-a-slash", "unknown-type", "no-arn"],
    )
    def test_where_it_cannot_be_decided_the_finding_stays_and_is_not_definite(
        self, engine: HybridEngine, resource: object, decided: set[str]
    ) -> None:
        report = scan(engine, agent_with_every_action_on(resource))

        found = held(report)
        assert decided <= set(found)
        assert set(found.values()) == {CONDITIONAL}
        # And it says why
        for threat in report.threats:
            if threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX):
                # The open point is about the finding and stands on it, as the open
                # points of the capability catalog do
                texts = [entry["text"] for entry in threat.metadata["assumptions"]]
                assert any("cannot be told from the pattern" in text for text in texts)
                assert "It holds if:" in threat.description

    @pytest.mark.parametrize(
        ("resource", "capabilities"),
        [
            ("arn:aws:bedrock-agentcore:*:*:memory/prod-*", {"memory.read", "memory.write"}),
            ("arn:aws:bedrock-agentcore:*:*:runtime/prod-*", {"runtime.invoke", "runtime.exec"}),
            ("arn:aws:s3:::logs-*", {"data.read", "data.write"}),
            ("arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod-*", {"secrets.read"}),
        ],
    )
    def test_a_pattern_for_some_names_of_a_kind_is_a_wildcard_grant_for_certain(
        self, engine: HybridEngine, resource: str, capabilities: set[str]
    ) -> None:
        found = held(scan(engine, agent_with_every_action_on(resource)))

        assert capabilities <= set(found)
        assert {found[capability] for capability in capabilities} == {DEFINITE}

    def test_an_undecided_pattern_still_rules_out_what_it_can(self, engine: HybridEngine) -> None:
        unknown_type = sub("arn:${AWS::Partition}:bedrock-agentcore:*:*:${AWS::StackName}/*")

        found = held(scan(engine, agent_with_every_action_on(unknown_type)))

        # Another service is another service whatever the stack is called
        assert not {"secrets.read", "data.read", "image.pull", "sts.assume", "lambda.modify"} & set(
            found
        )

    def test_an_exclusion_counts_unless_it_takes_the_whole_kind_out(
        self, engine: HybridEngine
    ) -> None:
        def excluding(*resources: str) -> dict[str, Any]:
            statement = {"Effect": "Allow", "Action": "*", "NotResource": list(resources)}
            return template(Role=role(statement), Agent=runtime("Role"))

        everything = held(scan(engine, excluding("arn:aws:s3:::audit-logs/*")))
        no_memory = held(scan(engine, excluding("arn:aws:bedrock-agentcore:*:*:memory/*")))
        one_memory = held(
            scan(engine, excluding("arn:aws:bedrock-agentcore:us-east-1:111122223333:memory/m-1"))
        )

        assert set(everything) == set(CAPABILITIES)
        assert "memory.read" not in no_memory and "memory.write" not in no_memory
        assert {"runtime.exec", "secrets.read", "gateway.invoke"} <= set(no_memory)
        assert one_memory["memory.read"] == DEFINITE


class TestALiteralArnOfAnotherType:
    """A literal ARN is an external target of the capabilities of its own type only (F6)."""

    @pytest.mark.parametrize(
        ("resource", "capabilities"),
        [
            ("gateway/partner-0123456789", {"gateway.invoke", "control.tamper"}),
            ("memory/partner-0123456789", {"memory.read", "memory.write", "control.tamper"}),
            ("runtime/partner-0123456789", {"control.tamper"}),
        ],
    )
    @pytest.mark.parametrize("typed", [True, False], ids=["as-text", "with-the-stack"])
    def test_it_is_a_target_of_its_own_type(
        self, engine: HybridEngine, resource: str, capabilities: set[str], typed: bool
    ) -> None:
        text = f"arn:aws:bedrock-agentcore:us-east-1:111122223333:{resource}"
        named = text if typed else sub(STACK + resource)
        report = scan(
            engine,
            template(
                Notes=memory(),
                Role=role(allow("bedrock-agentcore:*", named)),
                Agent=runtime("Role"),
                # One resource named by text is a path only on a role that is shared
                Second=runtime("Role"),
            ),
        )

        found = {(target, capability) for _, target, capability, _, _ in paths(report)}
        kind = resource.split("/")[0]
        assert {capability for _, capability in found} == capabilities
        assert {target.split(":")[1] for target, _ in found} == {kind}
        # One resource named by text is a named resource: no role-level finding
        assert unscoped(report) == set()
        # Typed out, the resource may be in another account: conditional at most
        certainties = {certainty for *_, certainty in paths(report)}
        if typed:
            assert certainties == {CONDITIONAL}
        elif kind == "memory":
            # In the account of the stack by reference, and no gate that is not known
            assert certainties == {DEFINITE}


# -- A least-privilege grant, however its ARN is spelled (review finding F7) ----------------------

PULL = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
TOKEN = allow("ecr:GetAuthorizationToken", "*")


def repository(name: str) -> Resource:
    return {"Type": "AWS::ECR::Repository", "Properties": {"RepositoryName": name}}


class TestAGrantWrittenForOneNode:
    def objects(self, resource: object, *, shared: bool = False, name: str = "") -> dict[str, Any]:
        resources = {
            "Data": bucket(name),
            "Role": role(allow(with_further("s3:GetObject"), resource)),
            "Agent": runtime("Role"),
        }
        if shared:
            resources["Second"] = runtime("Role")
        return template(**resources)

    SPELLINGS = [
        (sub("${Data.Arn}/*"), ""),
        ({"Fn::Join": ["", [get_att("Data", "Arn"), "/*"]]}, ""),
        (sub("arn:${AWS::Partition}:s3:::${Data}/*"), ""),
        ("arn:aws:s3:::agent-data/*", "agent-data"),
        (sub("arn:${AWS::Partition}:s3:::agent-data/*"), "agent-data"),
    ]
    IDS = ["arn/*", "join", "name/*", "text/*", "sub-text/*"]

    @pytest.mark.parametrize(
        ("resource", "name", "certainty"),
        [
            # Whether the name the stack gives the bucket begins another is not known
            (sub("${Data.Arn}*"), "", CONDITIONAL),
            ("arn:aws:s3:::agent-data*", "agent-data", DEFINITE),
        ],
        ids=["arn*", "text*"],
    )
    def test_the_arn_of_a_bucket_and_a_star_is_a_wildcard_grant(
        self, engine: HybridEngine, resource: object, name: str, certainty: str
    ) -> None:
        """It names every bucket whose name begins as this one's does, in the input or not."""
        report = scan(engine, self.objects(resource, name=name))

        assert paths(report) == {("Agent", "Data", "data.read", 1, DEFINITE)}
        assert unscoped(report) == {("Role", "data.read", certainty)}

    @pytest.mark.parametrize(("resource", "name"), SPELLINGS, ids=IDS)
    def test_the_objects_of_one_bucket_are_inventory_however_the_arn_is_spelled(
        self, engine: HybridEngine, resource: object, name: str
    ) -> None:
        report = scan(engine, self.objects(resource, name=name))

        assert paths(report) == set()
        assert unscoped(report) == set()
        assert reach(report, "Agent") == {("data.read", "Data", DEFINITE, False)}

    @pytest.mark.parametrize(("resource", "name"), SPELLINGS, ids=IDS)
    def test_on_a_shared_role_the_same_grant_is_a_path_for_each_agent(
        self, engine: HybridEngine, resource: object, name: str
    ) -> None:
        report = scan(engine, self.objects(resource, name=name, shared=True))

        assert paths(report) == {
            ("Agent", "Data", "data.read", 1, DEFINITE),
            ("Second", "Data", "data.read", 1, DEFINITE),
        }
        assert unscoped(report) == set()

    def test_the_objects_under_one_prefix_of_one_bucket_are_no_wildcard_grant(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, self.objects("arn:aws:s3:::agent-data/reports/*", name="agent-data"))

        # Some objects of the bucket and not all: listed as unknown, as it was before
        assert paths(report) == set()
        assert unscoped(report) == set()
        assert reach(report, "Agent") == {("data.read", "Data", UNKNOWN, False)}

    def test_a_glob_that_is_not_confined_to_the_bucket_is_still_unscoped(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, self.objects("arn:aws:s3:::agent-*", name="agent-data"))

        assert paths(report) == {("Agent", "Data", "data.read", 1, DEFINITE)}
        assert unscoped(report) == {("Role", "data.read", DEFINITE)}

    def test_a_glob_for_one_bucket_that_covers_a_second_is_a_path_to_the_second(
        self, engine: HybridEngine
    ) -> None:
        report = scan(
            engine,
            template(
                Data=bucket("data"),
                Archive=bucket("data-archive"),
                Role=role(allow(with_further("s3:GetObject"), sub("${Data.Arn}*"))),
                Agent=runtime("Role"),
            ),
        )

        # It provably covers both, and every other bucket whose name begins so
        assert paths(report) == {
            ("Agent", "Archive", "data.read", 1, DEFINITE),
            ("Agent", "Data", "data.read", 1, DEFINITE),
        }
        assert unscoped(report) == {("Role", "data.read", DEFINITE)}

    def test_a_bucket_it_cannot_be_told_of_is_listed_as_unknown_and_is_no_path(
        self, engine: HybridEngine
    ) -> None:
        report = scan(
            engine,
            template(
                Data=bucket(),
                Other=bucket(),
                Role=role(allow(with_further("s3:GetObject"), sub("${Data.Arn}*"))),
                Agent=runtime("Role"),
            ),
        )

        assert paths(report) == {("Agent", "Data", "data.read", 1, DEFINITE)}
        assert reach(report, "Agent") == {
            ("data.read", "Data", DEFINITE, False),
            ("data.read", "Other", UNKNOWN, False),
        }

    def test_a_typed_arn_names_the_repository_of_that_name_and_is_inventory(
        self, engine: HybridEngine
    ) -> None:
        typed = "arn:aws:ecr:us-east-1:123456789012:repository/team/app"
        report = scan(
            engine,
            template(
                App=repository("team/app"),
                Role=role(allow(PULL, typed), TOKEN),
                Agent=runtime("Role"),
            ),
        )

        assert paths(report) == set()
        assert unscoped(report) == set()
        assert reach(report, "Agent") == {("image.pull", "App", CONDITIONAL, False)}

    @pytest.mark.parametrize("shared", [False, True], ids=["one-agent", "two-agents"])
    def test_a_typed_arn_of_something_the_input_does_not_create_is_one_resource(
        self, engine: HybridEngine, shared: bool
    ) -> None:
        """Listed for the agent; a path only where two agents run as the role."""
        typed = "arn:aws:ecr:us-east-1:123456789012:repository/team/elsewhere"
        more = {"Second": runtime("Role")} if shared else {}
        report = scan(
            engine,
            template(
                App=repository("team/app"),
                Role=role(allow(PULL, typed), TOKEN),
                Agent=runtime("Role"),
                **more,
            ),
        )

        outside = f"external:aws_ecr_repository:{typed}"
        assert ("image.pull", outside, CONDITIONAL, False) in reach(report, "Agent")
        assert {(entry, target) for entry, target, _, _, _ in paths(report)} == {
            (agent, outside) for agent in (("Agent", "Second") if shared else ())
        }
        assert unscoped(report) == set()

    def test_a_glob_that_begins_as_a_gated_out_node_is_no_wildcard_grant_either(
        self, engine: HybridEngine
    ) -> None:
        # The other runtime takes JWT inbound auth: no hop to it exists, and the grant
        # is still one on that runtime and its endpoints
        other = runtime("OtherRole")
        other["Properties"]["AuthorizerConfiguration"] = {
            "CustomJWTAuthorizer": {
                "DiscoveryUrl": "https://idp.example.com/.well-known/openid-configuration",
                "AllowedAudience": ["agents"],
            }
        }
        report = scan(
            engine,
            template(
                OtherRole=role(),
                Other=other,
                Role=role(
                    allow("bedrock-agentcore:InvokeAgentRuntime", sub("${Other.AgentRuntimeArn}*"))
                ),
                Agent=runtime("Role"),
            ),
        )

        assert paths(report) == set()
        assert unscoped(report) == set()


class TestACapabilityAskedInSeveralPlaces:
    """The role-level finding needs a grant in every place, and cites one per place (F1)."""

    DIRECTORY = (
        "arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default"
    )
    TOKEN_FOR_USER = "bedrock-agentcore:GetWorkloadAccessTokenForUserId"

    def minting(self, *resources: str) -> dict[str, Any]:
        return template(
            Role=role(allow(self.TOKEN_FOR_USER, list(resources))), Agent=runtime("Role")
        )

    def test_the_documented_grant_names_the_directory_and_a_wildcard_of_identities(
        self, engine: HybridEngine
    ) -> None:
        identities = f"{self.DIRECTORY}/workload-identity/support_agent-*"
        report = scan(engine, self.minting(self.DIRECTORY, identities))

        assert held(report) == {"identity.mint_user_token": DEFINITE}
        (finding,) = [t for t in report.threats if t.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX)]
        # One statement, cited once for each place the action is asked on
        assert [entry["resource"] for entry in finding.metadata["evidence"]] == [
            identities,
            self.DIRECTORY,
        ]

    def test_without_the_directory_the_action_is_not_held_for_certain(
        self, engine: HybridEngine
    ) -> None:
        identities = f"{self.DIRECTORY}/workload-identity/support_agent-*"

        # Whether the pattern for identities names a directory cannot be told
        assert held(scan(engine, self.minting(identities))) == {
            "identity.mint_user_token": CONDITIONAL
        }

    def test_a_directory_and_one_identity_named_by_text_are_no_wildcard_grant(
        self, engine: HybridEngine
    ) -> None:
        one = f"{self.DIRECTORY}/workload-identity/support_agent-0123456789"

        assert held(scan(engine, self.minting(self.DIRECTORY, one))) == {}

    def test_the_directory_alone_is_no_grant_on_an_identity(self, engine: HybridEngine) -> None:
        assert held(scan(engine, self.minting(self.DIRECTORY))) == {}

    def test_an_endpoint_named_by_text_does_not_stand_for_the_endpoints_of_every_runtime(
        self, engine: HybridEngine
    ) -> None:
        runtimes = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/prod-?"
        one = (
            "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/prod-1/runtime-endpoint/live"
        )
        report = scan(
            engine,
            template(
                Role=role(allow("bedrock-agentcore:InvokeAgentRuntime", [runtimes, one])),
                Agent=runtime("Role"),
            ),
        )

        # What lies under a target pins the target: text there is a named resource
        assert held(report) == {}


# -- The cap of a policy that rests on an assumption (review finding F8) --------------------------
#
# ``RolePolicy.certainty_cap`` says how sure a grant from a policy can be at most. The
# role assembly also marks statements that hold only under an assumption, and the
# evaluator answers conditional for a marked statement by itself. The cap is the guard
# that does not depend on that mark: for a statement the assembly leaves unmarked, and
# for the day a mark is lost. Each kind of capped policy is held to it here.

IS_PROD = {"IsProd": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
INVOKE = "bedrock-agentcore:InvokeAgentRuntime"


def under_a_condition(**resources: Resource) -> dict[str, Any]:
    return {**template(**resources), "Conditions": IS_PROD}


def roles_of(data: dict[str, Any]) -> tuple[InfraGraph, Any]:
    graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data))
    return graph, only_scope(graph).roles


def without_marks(roles: Any) -> Any:
    """The role assembly with no statement marked as holding only under an assumption."""

    def unmarked(policy: Any) -> Any:
        document = policy.document
        if not isinstance(document, iam.Policy):
            return policy
        statements = tuple(
            dataclasses.replace(entry, assumed=False) for entry in document.statements
        )
        return dataclasses.replace(
            policy, document=dataclasses.replace(document, statements=statements)
        )

    changed = []
    for model in roles.roles:
        boundary = unmarked(model.boundary) if model.boundary is not None else None
        changed.append(
            dataclasses.replace(
                model,
                identity=tuple(unmarked(policy) for policy in model.identity),
                trust=unmarked(model.trust),
                boundary=boundary,
            )
        )
    return dataclasses.replace(roles, roles=tuple(changed))


def capped(roles: Any) -> dict[str, set[AssumptionKind]]:
    """The policies whose grants are conditional at most, each with what it rests on."""
    found: dict[str, set[AssumptionKind]] = {}
    for model in roles.roles:
        for policy in (*model.identity, model.trust):
            if policy.certainty_cap is ReachCertainty.CONDITIONAL:
                found[policy.label] = {entry.kind for entry in policy.assumptions}
    return found


def definite_from(analysis: access.AccessAnalysis, policies: dict[str, Any]) -> list[str]:
    """Every finding that is definite although it cites one of ``policies``."""
    found = []
    for path in analysis.paths:
        for hop in path.hops:
            cited = {entry.policy for entry in hop.evidence} & set(policies)
            if cited and hop.certainty is ReachCertainty.DEFINITE:
                found.append(f"{path.entry} -> {path.target} ({hop.capability})")
    for grant in analysis.unscoped:
        cited = {entry.policy for entry in grant.evidence} & set(policies)
        if cited and grant.certainty is ReachCertainty.DEFINITE:
            found.append(f"{grant.role} ({grant.capability})")
    return found


def the_evaluator_alone_is_sure(roles: Any, policies: dict[str, Any]) -> set[AssumptionKind]:
    """The kinds of assumption under which the evaluator, asked directly, answers definite.

    For the statements of the capped policies, without the cap: where this is not empty,
    the cap is the only thing between such a statement and a definite finding.
    """
    actions = {
        action
        for capability in CATALOG.capabilities()
        for kind in capability.target_kinds
        for group in capability.needs(kind)
        for action in group.actions
    }
    kinds: set[AssumptionKind] = set()
    for model in roles.roles:
        for action in sorted(actions):
            for grant in iam.grants(model.policy_set(), action):
                label = grant.statement.policy
                if label in policies and grant.certainty is iam.Certainty.DEFINITE:
                    kinds |= policies[label]
    return kinds


# Plans whose policies are recovered from a data source or hold a computed read, and
# that report a path
PLANS_WITH_CAPPED_POLICIES = (
    "shared_wildcard_role",
    "harness",
    "passrole_privesc",
    "lambda_target_modify",
)


class TestTheCapOfAPolicy:
    def test_a_plain_statement_beside_one_a_condition_decides_is_conditional(
        self, engine: HybridEngine
    ) -> None:
        either = {"Fn::If": ["IsProd", get_att("One", "MemoryArn"), get_att("Two", "MemoryArn")]}
        data = under_a_condition(
            One=memory(),
            Two=memory(),
            Role=role(allow("bedrock-agentcore:GetEvent", either), allow(INVOKE, RUNTIMES)),
            First=runtime("Role"),
            Second=runtime("Role"),
        )
        _, roles = roles_of(data)
        (policy,) = roles.get("Role").identity
        # The assembly marks the statement that holds the choice and not the other one
        assert [entry.assumed for entry in policy.document.statements] == [True, False]
        assert policy.certainty_cap is ReachCertainty.CONDITIONAL

        report = scan(engine, data)

        assert ("First", "Second", "runtime.invoke", 1, CONDITIONAL) in paths(report)
        assert ("Second", "First", "runtime.invoke", 1, CONDITIONAL) in paths(report)
        assert ("Role", "runtime.invoke", CONDITIONAL) in unscoped(report)
        assert DEFINITE not in {certainty for *_, certainty in paths(report)}
        assert DEFINITE not in {certainty for *_, certainty in unscoped(report)}

    def test_a_statement_every_alternative_of_a_document_holds_is_conditional(
        self, engine: HybridEngine
    ) -> None:
        invoke = allow(INVOKE, RUNTIMES)
        longer = {
            "Version": "2012-10-17",
            "Statement": [invoke, allow("bedrock-agentcore:GetEvent", sub(STACK + "memory/*"))],
        }
        shorter = {"Version": "2012-10-17", "Statement": [invoke]}
        chosen = role()
        chosen["Properties"]["Policies"] = [
            {"PolicyName": "access", "PolicyDocument": {"Fn::If": ["IsProd", longer, shorter]}}
        ]
        data = under_a_condition(
            Notes=memory(), Role=chosen, First=runtime("Role"), Second=runtime("Role")
        )
        _, roles = roles_of(data)
        (policy,) = roles.get("Role").identity
        # What both documents state is certain to be deployed, and is not marked
        assert sorted(entry.assumed for entry in policy.document.statements) == [False, True]

        report = scan(engine, data)

        assert {certainty for *_, certainty in paths(report)} == {CONDITIONAL}
        assert unscoped(report) == {
            ("Role", "runtime.invoke", CONDITIONAL),
            ("Role", "memory.read", CONDITIONAL),
        }

    def attached_under_a_condition(self) -> dict[str, Any]:
        document = {"Version": "2012-10-17", "Statement": [allow(INVOKE, RUNTIMES)]}
        attached = {
            "Type": "AWS::IAM::Policy",
            "Properties": {
                "PolicyName": "access",
                "Roles": [{"Fn::If": ["IsProd", ref("Role"), ref("Spare")]}],
                "PolicyDocument": document,
            },
        }
        return under_a_condition(
            Role=role(),
            Spare=role(),
            Access=attached,
            First=runtime("Role"),
            Second=runtime("Role"),
        )

    def test_without_the_marks_of_the_assembly_the_cap_alone_holds(self) -> None:
        """Every kind of capped policy, in real inputs, with the mark taken away."""
        seen: set[AssumptionKind] = set()
        sure: set[AssumptionKind] = set()
        graphs = [roles_of(self.attached_under_a_condition())]
        for name in PLANS_WITH_CAPPED_POLICIES:
            graph = support.graph(name, "plan.json")
            graphs.append((graph, only_scope(graph).roles))
        for graph, roles in graphs:
            policies = capped(roles)
            assert policies, "the input has no policy that rests on an assumption"
            stripped = without_marks(roles)
            seen |= set().union(*policies.values())
            sure |= the_evaluator_alone_is_sure(stripped, policies)

            analysis = access.analyze(only_scope(graph), stripped, CATALOG)

            assert definite_from(analysis, policies) == []
            assert analysis.paths or analysis.unscoped
        every_kind = {
            AssumptionKind.RECOVERED_DOCUMENT,
            AssumptionKind.COMPUTED_READ,
            AssumptionKind.CONDITIONAL_REFERENCE,
        }
        assert seen == every_kind
        # And for each kind the evaluator, left alone, would have answered definite
        assert sure == every_kind

    def test_with_the_marks_the_same_inputs_say_the_same(self) -> None:
        for name in PLANS_WITH_CAPPED_POLICIES:
            graph = support.graph(name, "plan.json")
            marked = access.analyze(only_scope(graph), only_scope(graph).roles, CATALOG)
            stripped = access.analyze(
                only_scope(graph), without_marks(only_scope(graph).roles), CATALOG
            )

            assert [path.to_dict() for path in stripped.paths] == [
                path.to_dict() for path in marked.paths
            ], name
            assert [(g.role, g.capability, g.certainty) for g in stripped.unscoped] == [
                (g.role, g.capability, g.certainty) for g in marked.unscoped
            ], name

    def test_a_policy_that_could_not_be_read_is_cited_nowhere(self, engine: HybridEngine) -> None:
        for file in ("template.json", "plan.json"):
            report = support.report("computed_policy", file)
            opaque = {
                policy.label
                for model in only_scope(support.graph("computed_policy", file)).roles.roles
                for policy in model.identity
                if policy.certainty_cap is ReachCertainty.UNKNOWN
            }
            assert opaque
            cited = {
                entry.policy
                for threat in report.threats
                if threat.agent_path is not None
                for hop in threat.agent_path.hops
                for entry in hop.evidence
            }
            assert not cited & opaque


# -- A secret named by its name and the suffix AWS adds (review, design note on ARNs) -------------

SECRETS = "arn:${AWS::Partition}:secretsmanager:${AWS::Region}:${AWS::AccountId}:secret:"
READ_SECRET = "secretsmanager:GetSecretValue"


class TestASecretNamedByItsName:
    """``secret:<name>-??????`` is how AWS documents a grant on one secret."""

    def reading(self, resource: object, **more: Resource) -> dict[str, Any]:
        return template(
            Vault=secret("service/credentials"),
            Role=role(allow(READ_SECRET, resource)),
            Agent=runtime("Role"),
            **more,
        )

    def test_the_arn_of_a_named_secret_is_written_with_its_name(self) -> None:
        graph, _ = roles_of(template(Vault=secret("service/credentials"), Other=secret("")))
        arns = access_adapters.RoleArns()

        assert str(arns.spelled(only_scope(graph).nodes["Vault"])).endswith(
            ":secret:service/credentials-<node:Vault#attr:generated-suffix>"
        )
        # A name the input does not state as text: the whole id stays one reference
        assert str(arns.spelled(only_scope(graph).nodes["Other"])).endswith(
            ":secret:<node:Other#id>"
        )

    @pytest.mark.parametrize(
        ("suffix", "certainty"),
        [
            # The six characters AWS adds, each by a question mark: that secret and no other
            ("-??????", DEFINITE),
        ],
    )
    def test_the_name_and_six_question_marks_is_a_grant_on_that_secret(
        self, engine: HybridEngine, suffix: str, certainty: str
    ) -> None:
        report = scan(engine, self.reading(sub(SECRETS + "service/credentials" + suffix)))

        assert paths(report) == set()
        assert unscoped(report) == set()
        assert reach(report, "Agent") == {("secrets.read", "Vault", certainty, False)}

    @pytest.mark.parametrize("suffix", ["-*", "-?????*", "-???????"])
    def test_a_star_for_the_suffix_also_names_other_secrets(
        self, engine: HybridEngine, suffix: str
    ) -> None:
        """``name-*`` is ``name-replica-AbCdEf`` as well: a wildcard grant of the role."""
        report = scan(engine, self.reading(sub(SECRETS + "service/credentials" + suffix)))

        assert {capability for _, capability, _ in unscoped(report)} == {"secrets.read"}

    def test_it_says_the_same_as_a_reference_to_the_secret(self, engine: HybridEngine) -> None:
        by_name = scan(engine, self.reading(sub(SECRETS + "service/credentials-??????")))
        by_reference = scan(engine, self.reading(ref("Vault")))

        assert reach(by_name, "Agent") == reach(by_reference, "Agent")
        assert paths(by_name) == paths(by_reference) == set()
        assert unscoped(by_name) == unscoped(by_reference) == set()

    def test_on_a_shared_role_it_is_a_path(self, engine: HybridEngine) -> None:
        resource = sub(SECRETS + "service/credentials-??????")
        report = scan(engine, self.reading(resource, Second=runtime("Role")))

        assert paths(report) == {
            ("Agent", "Vault", "secrets.read", 1, DEFINITE),
            ("Second", "Vault", "secrets.read", 1, DEFINITE),
        }

    def test_the_name_without_the_hyphen_also_covers_secrets_that_start_the_same(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, self.reading(sub(SECRETS + "service/credentials*")))

        # Not confined to the one secret: a path, and a wildcard grant of the role
        assert paths(report) == {("Agent", "Vault", "secrets.read", 1, DEFINITE)}
        assert {capability for _, capability, _ in unscoped(report)} == {"secrets.read"}

    def test_a_second_secret_whose_name_continues_the_first_is_reached_and_reported(
        self, engine: HybridEngine
    ) -> None:
        resource = sub(SECRETS + "service/credentials-*")
        report = scan(engine, self.reading(resource, Backup=secret("service/credentials-backup")))

        # The star for the suffix of one secret runs on into the name of the other
        assert paths(report) == {
            ("Agent", "Backup", "secrets.read", 1, DEFINITE),
            ("Agent", "Vault", "secrets.read", 1, DEFINITE),
        }
        assert {capability for _, capability, _ in unscoped(report)} == {"secrets.read"}

    @pytest.mark.parametrize(
        ("suffix", "one"),
        [
            ("-??????", True),
            # Without the hyphen the marks stand for it too, and no secret is named so
            ("??????", False),
            # One mark too many or too few, or a star before them, is a glob over others
            ("-??????x", False),
            ("-?????", False),
            ("-*-??????", False),
        ],
    )
    def test_only_a_name_a_hyphen_and_six_marks_is_one_secret_outside(
        self, engine: HybridEngine, suffix: str, one: bool
    ) -> None:
        """The hyphen is checked here, the rest by ``Questions.confined_to``: both matter."""
        theirs = "arn:aws:secretsmanager:us-east-1:111122223333:secret:theirs" + suffix
        report = scan(engine, self.reading(theirs))

        if one:
            outside = f"external:aws_secretsmanager_secret:{theirs}"
            assert reach(report, "Agent") == {("secrets.read", outside, CONDITIONAL, False)}
            assert unscoped(report) == set()
        else:
            assert reach(report, "Agent") == set()
            assert unscoped(report) == {("Role", "secrets.read", DEFINITE)}

    def test_a_secret_of_another_name_is_not_reached(self, engine: HybridEngine) -> None:
        report = scan(engine, self.reading(sub(SECRETS + "billing/credentials-*")))

        assert reach(report, "Agent") == set()
        assert paths(report) == set()


# -- One resource under two addresses (review, design note "two nodes are two resources") --------


class TestOneResourceUnderTwoAddresses:
    """A Deny written for one node holds for a node the input gives the very same ARN."""

    def stack(self, first: str, second: str) -> dict[str, Any]:
        return template(
            First=bucket(first),
            Second=bucket(second),
            Role=role(
                allow(with_further("s3:GetObject"), "*"),
                deny("s3:GetObject", sub("${First.Arn}/*")),
            ),
            Agent=runtime("Role"),
        )

    def test_two_nodes_are_two_resources_and_a_deny_on_one_leaves_the_other(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, self.stack("orders", "invoices"))

        assert paths(report) == {("Agent", "Second", "data.read", 1, DEFINITE)}
        assert not {row for row in reach(report, "Agent") if row[1] == "First"}

    def test_two_nodes_the_input_gives_one_arn_are_one_resource_and_both_are_denied(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, self.stack("orders", "orders"))

        assert paths(report) == set()
        assert not {row for row in reach(report, "Agent") if row[0] == "data.read"}

    def test_nodes_whose_names_the_input_does_not_state_are_not_taken_for_one(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, self.stack("", ""))

        assert paths(report) == {("Agent", "Second", "data.read", 1, DEFINITE)}


# -- A Deny on the ARN of a node followed by a wildcard (review, minor finding) -------------------


def gateway(role_name: str) -> Resource:
    return {
        "Type": "AWS::BedrockAgentCore::Gateway",
        "Properties": {
            "Name": "tools",
            "RoleArn": get_att(role_name, "Arn"),
            "ProtocolType": "MCP",
            "AuthorizerType": "AWS_IAM",
        },
    }


class TestADenyOnAnArnAndAWildcard:
    def test_for_a_runtime_it_is_about_that_runtime_and_no_other(
        self, engine: HybridEngine
    ) -> None:
        report = scan(
            engine,
            template(
                Role=role(
                    allow(with_further(INVOKE), RUNTIMES),
                    deny(INVOKE, sub("${First.AgentRuntimeArn}*")),
                ),
                First=runtime("Role"),
                Second=runtime("Role"),
            ),
        )

        # No id of a runtime begins another: the other runtime is reached for certain,
        # and the one the Deny names is not reached at all
        assert paths(report) == {("First", "Second", "runtime.invoke", 1, DEFINITE)}
        assert not {row for row in reach(report, "Second") if row[1] == "First"}

    def test_for_a_gateway_it_may_be_about_another_one_and_the_doubt_is_kept(
        self, engine: HybridEngine
    ) -> None:
        invoke = "bedrock-agentcore:InvokeGateway"
        report = scan(
            engine,
            template(
                GatewayRole=role(),
                One=gateway("GatewayRole"),
                Two=gateway("GatewayRole"),
                Role=role(
                    allow(invoke, sub(STACK + "gateway/*")),
                    deny(invoke, sub("${One.GatewayArn}*")),
                ),
                Agent=runtime("Role"),
            ),
        )

        # The name of a gateway may hold a hyphen, so one id can begin another
        assert paths(report) == {("Agent", "Two", "gateway.invoke", 1, CONDITIONAL)}

    def test_the_kinds_are_the_ones_whose_documented_id_cannot_begin_another(self) -> None:
        """The table is held to the vendored CloudFormation schemas it was read from."""
        ids = {
            "runtime": ("AWS::BedrockAgentCore::Runtime", "AgentRuntimeId"),
            "harness": ("AWS::BedrockAgentCore::Harness", "HarnessId"),
            "code_interpreter": (
                "AWS::BedrockAgentCore::CodeInterpreterCustom",
                "CodeInterpreterId",
            ),
            "browser": ("AWS::BedrockAgentCore::BrowserCustom", "BrowserId"),
            "memory": ("AWS::BedrockAgentCore::Memory", "MemoryId"),
            "gateway": ("AWS::BedrockAgentCore::Gateway", "GatewayIdentifier"),
            "policy_engine": ("AWS::BedrockAgentCore::PolicyEngine", "PolicyEngineId"),
        }
        # A name without a hyphen, a hyphen, ten letters or digits; a custom interpreter
        # or browser may instead be the one AWS owns, whose id holds no hyphen at all
        sealed = re.compile(
            r"\^?\(?(aws\\\.[a-z]+\\\.v1\|)?"
            r"\[a-zA-Z\]\[a-zA-Z0-9_\]\{0,\d+\}-\[a-zA-Z0-9\]\{10\}\)?\$?"
        )
        found = set()
        for kind, (type_name, attribute) in ids.items():
            schema = snapshots._schema(type_name)
            stated = schema["properties"][attribute]
            if "$ref" in stated:
                stated = schema["definitions"][stated["$ref"].rsplit("/", 1)[-1]]
            if sealed.fullmatch(stated["pattern"]):
                found.add(kind)

        assert (
            found
            == access_adapters.SEALED_KINDS
            == {
                "runtime",
                "harness",
                "code_interpreter",
                "browser",
            }
        )


# -- A conditional finding about a role says why ---------------------------------------------------

AC_ACTION = "bedrock-agentcore:"


def role_findings(report: ThreatReport) -> dict[str, Any]:
    """The role-level findings by capability."""
    return {
        threat.metadata["capability"]: threat
        for threat in report.threats
        if threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX)
    }


def stated_reasons(threat: Any) -> list[tuple[str, str]]:
    """What a role-level finding rests on: kind and subject, of the finding and its statements."""
    found = [(entry["kind"], entry["subject"]) for entry in threat.metadata.get("assumptions", [])]
    for cited in threat.metadata["evidence"]:
        found += [(entry["kind"], entry["subject"]) for entry in cited.get("assumptions", [])]
    return found


class TestAConditionalRoleFindingSaysWhy:
    """Every way a wildcard grant comes out conditional names the reason.

    The open points of the capability catalog made such a finding conditional without
    a word: an action that lists no resource type and is granted on less than ``*``,
    an update that names a role without a wildcard to pass it, a kind of target no
    source settles, and what a capability needs beside its target. Each is named by
    the assumption the catalog words for it, in the metadata and in the description.
    """

    BROWSER = [AC_ACTION + "StartBrowserSession", AC_ACTION + "ConnectBrowserAutomationStream"]
    CREATE = [
        AC_ACTION + "CreateCodeInterpreter",
        AC_ACTION + "StartCodeInterpreterSession",
        AC_ACTION + "InvokeCodeInterpreter",
    ]
    CASES: dict[str, tuple[list[dict[str, Any]], str, str]] = {
        "an action without a resource type, on a glob": (
            [allow(BROWSER, sub(STACK + "browser-custom/*"))],
            "browser.drive",
            "unlisted-action-scoped-grant",
        ),
        "an update that names a role, without a wildcard to pass it": (
            [
                allow(AC_ACTION + "UpdateAgentRuntime", sub(STACK + "runtime/*")),
                allow(AC_ACTION + "PassCapacityProvider", "*"),
            ],
            "control.tamper",
            "update-without-pass-role",
        ),
        "a command on harnesses": (
            [allow(AC_ACTION + "InvokeAgentRuntimeCommand", sub(STACK + "harness/*"))],
            "runtime.exec",
            "command-on-harness-arn",
        ),
        "a create action without a resource type, beside the target": (
            [
                allow(CREATE, sub(STACK + "code-interpreter-custom/*")),
                allow(["iam:PassRole", AC_ACTION + "TagResource"], "*"),
            ],
            "iam.pass_role_create",
            "unlisted-action-scoped-grant",
        ),
    }

    @staticmethod
    def agent(*statements: dict[str, Any]) -> dict[str, Any]:
        return template(Role=role(*statements), Agent=runtime("Role"))

    @pytest.mark.parametrize("case", sorted(CASES))
    def test_the_open_point_is_named(self, engine: HybridEngine, case: str) -> None:
        statements, capability, open_point = self.CASES[case]

        finding = role_findings(scan(engine, self.agent(*statements)))[capability]

        assert finding.metadata["certainty"] == CONDITIONAL
        assert stated_reasons(finding) == [(AssumptionKind.OPEN_QUESTION.value, open_point)]
        (reason,) = finding.metadata["assumptions"]
        # The sentence of the catalog is what the finding shows
        assert f"It holds if: {reason['text']}" in finding.description

    def test_the_same_grants_on_everything_are_definite_and_rest_on_nothing(
        self, engine: HybridEngine
    ) -> None:
        report = scan(
            engine,
            self.agent(
                allow([*self.BROWSER, AC_ACTION + "UpdateAgentRuntime", *self.CREATE], "*"),
                allow(
                    [
                        "iam:PassRole",
                        AC_ACTION + "PassCapacityProvider",
                        AC_ACTION + "TagResource",
                    ],
                    "*",
                ),
            ),
        )
        found = role_findings(report)

        for capability in ("browser.drive", "control.tamper", "iam.pass_role_create"):
            assert found[capability].metadata["certainty"] == DEFINITE
            assert "assumptions" not in found[capability].metadata
            assert "It holds if" not in found[capability].description

    def test_an_update_with_a_wildcard_to_pass_the_role_is_definite(
        self, engine: HybridEngine
    ) -> None:
        report = scan(
            engine,
            self.agent(
                allow(AC_ACTION + "UpdateAgentRuntime", sub(STACK + "runtime/*")),
                allow(["iam:PassRole", AC_ACTION + "PassCapacityProvider"], "*"),
            ),
        )

        assert role_findings(report)["control.tamper"].metadata["certainty"] == DEFINITE

    def test_no_conditional_role_finding_of_a_fixture_is_without_a_reason(self) -> None:
        """Every fixture in every form: a reason of its own, never the one for no reason."""
        fallback = access_reach._NOT_FOR_CERTAIN.text
        seen = 0
        for name in support.NAMES:
            for form in support.FORMS.values():
                for finding in role_findings(support.report(name, form)).values():
                    if finding.metadata["certainty"] != CONDITIONAL:
                        assert not stated_reasons(finding), (name, form)
                        continue
                    seen += 1
                    assert stated_reasons(finding), (name, form, finding.rule_id)
                    assert "It holds if: " in finding.description
                    assert fallback not in finding.description
        # The loop has to see enough of them to mean something. The fixture
        # permissions_boundary holds none since its boundary is evaluated: the boundary
        # allows its three unscoped grants for certain, in both template forms, and a
        # definite finding is checked above for stating no reason
        assert seen >= 24

    def test_the_cases_here_never_fall_back_on_the_reason_for_no_reason(
        self, engine: HybridEngine
    ) -> None:
        fallback = access_reach._NOT_FOR_CERTAIN.text
        for statements, _, _ in self.CASES.values():
            for threat in scan(engine, self.agent(*statements)).threats:
                assert fallback not in threat.description

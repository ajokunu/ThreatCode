"""A value that reads a third node (ACCESS-18, A-3).

A value of an agent built from an attribute of another node that the input does not
state named nothing and left nothing undetermined: review V6's environment value and
container URI that read ``random_id.suffix`` in a Terraform plan, beside a bucket whose
name reads it too or is stated, gave a definite path "which is not its own", and so did a
template's ``!GetAtt Rand.Value`` of a custom resource and ``${Bucket}-logs``.

The rule (``access_adapters.names_by_reference``, ``access_adapters.unstated_part``):

- a value that is, as a whole, one reference to an identifier of a node (its ARN or id
  by the identity table, or an id or an ARN that ``Ref`` returns; for a container URI also
  the repository's URI) names that node, which is the agent's own by the reference, and
  settles what the value is, as before; one reference to a node's name names that node,
  and for every other target stands for the name (ACCESS-19, M2,
  ``test_access_own_name_reference``), and a ``Ref`` whose return the identity table does
  not say (a queue, a topic, a parameter store entry, a custom resource) could be any text;
- the same expression on both sides, the same references with the same text around
  them, names the resource whose name it is, as the same parameter does (ACCESS-14,
  ``access_adapters.reference_form``);
- any other value that reads a node is one the input does not state for the part it
  reads, compared through each kind's name pattern with the known text around it: a
  reference to an attribute that is no identifier (a random value, the output of a
  custom resource), and a reference with text beside it (``${Bucket}-logs``), whether
  the input states the referenced name or not, because the scan does not compute the
  text a reference stands for;
- in a Terraform plan, a value known only after apply is one the input does not state,
  whatever it reads: the plan records what the expression refers to, never its text, so
  that ``aws_s3_bucket.b.bucket`` and ``"${aws_s3_bucket.b.bucket}-logs"`` read alike.

A snapshot holds no reference: its values are text, or not collected.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import get_att, scan, sub
from tests.test_agentcore.test_access_own_unmatched import (
    assert_definite_not_own,
    assert_undetermined,
    resource,
    rows,
    stack,
)
from tests.test_agentcore.test_access_own_unstated import with_uri
from tests.test_agentcore.test_access_region_rule import (
    ACCOUNT,
    RUNTIME,
    agent,
    analyze_plan,
    bucket,
    instance,
    plan,
)
from threatcode.agentcore import access_adapters
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir import resolved as ir
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import OwnNamedBy, OwnNamedByKind, OwnNamedWith, ThreatReport
from threatcode.parsers.cloudformation import CloudFormationParser

Json = dict[str, Any]

CUSTOM = {"Type": "Custom::Rand", "Properties": {"ServiceToken": "arn:aws:lambda:x"}}
HOST = "123456789012.dkr.ecr.us-east-1.amazonaws.com"
STATES = "{target} states a name that value could be"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def built(source: str, target: str = "Target", variable: str = "X") -> str:
    return (
        f"The environment variable {variable} of Agent holds a value which is built from an "
        f"attribute of {source}, and {target} states a name that value could be, so whether "
        f"{target} is the agent's own cannot be told, and it is taken not to be."
    )


def own_rows(report: ThreatReport, target: str) -> set[tuple[bool, str]]:
    return {(row.own, row.own_undetermined) for row in rows(report, target)}


# -- A template ------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["bucket", "table", "secret"])
def test_an_attribute_of_a_custom_resource_could_be_any_name(
    engine: HybridEngine, kind: str
) -> None:
    """``!GetAtt Rand.Value``: what the custom resource returns is not stated."""
    data = stack({"X": get_att("Rand", "Value")}, Rand=CUSTOM, Target=resource(kind, "beta-two"))
    assert_undetermined(scan(engine, data), "Target", built("Rand"))


def test_the_same_expression_on_both_sides_names_the_resource(engine: HybridEngine) -> None:
    """The bucket's name is ``!GetAtt Rand.Value`` too: the same text for certain."""
    value = get_att("Rand", "Value")
    data = stack({"X": value}, Rand=CUSTOM, Data=resource("bucket", value))
    by = (OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, "X", OwnNamedWith.NAME),)
    assert {(row.own, row.own_named_by) for row in rows(scan(engine, data), "Data")} == {(True, by)}


@pytest.mark.parametrize(
    ("name", "undetermined"),
    [("beta-logs", True), ("beta-two", False)],
)
def test_text_beside_a_reference_scopes_it(
    engine: HybridEngine, name: str, undetermined: bool
) -> None:
    """``${Rand.Value}-logs`` ends in ``-logs``: it could be ``beta-logs`` and never
    ``beta-two``, and never a memory's name, which holds no hyphen."""
    data = stack({"X": sub("${Rand.Value}-logs")}, Rand=CUSTOM, Target=resource("bucket", name))
    report = scan(engine, data)
    if undetermined:
        assert_undetermined(report, "Target", built("Rand"))
    else:
        assert_definite_not_own(report, "Target")
    memory = stack({"X": sub("${Rand.Value}-logs")}, Rand=CUSTOM, Target=resource("memory", None))
    assert_definite_not_own(scan(engine, memory), "Target")


@pytest.mark.parametrize("stated", [None, "alpha"], ids=["name-aws-makes", "stated-name"])
def test_a_reference_with_text_beside_it_is_not_compared_as_text(
    engine: HybridEngine, stated: str | None
) -> None:
    """``${Logs}-logs``, where Logs is a bucket: the reference names Logs, the agent's own;
    the text it stands for is not computed, whether or not the input states Logs's name,
    so a bucket whose name could end in ``-logs`` is of undetermined owner."""
    data = stack(
        {"X": sub("${Logs}-logs")},
        Logs=resource("bucket", stated),
        Target=resource("bucket", "alpha-logs"),
        Other=resource("bucket", "beta-two"),
    )
    report = scan(engine, data)
    assert own_rows(report, "Logs") == {(True, "")}
    assert_undetermined(report, "Target", built("Logs"))
    assert_definite_not_own(report, "Other")


@pytest.mark.parametrize(
    ("value", "referred"),
    [
        (get_att("Logs", "Arn"), "Logs"),
        (get_att("Notes", "MemoryId"), "Notes"),
        (get_att("Notes", "MemoryArn"), "Notes"),
        ({"Ref": "Notes"}, "Notes"),
    ],
    ids=["arn", "memory-id", "memory-arn", "memory-ref"],
)
def test_a_lone_reference_to_an_identifier_settles_the_value(
    engine: HybridEngine, value: Json, referred: str
) -> None:
    """As before: the reference names the resource it refers to, its own, and the value is
    its ARN or its id (a memory's ``Ref`` is its ARN), so the other bucket is not its own.
    A ``Ref`` to the bucket, whose ``Ref`` is its name, which AWS makes here, stands for that
    name instead (ACCESS-19, M2, ``test_access_own_name_reference``)."""
    data = stack(
        {"X": value},
        Logs=resource("bucket", None),
        Notes=resource("memory", "notes"),
        Other=resource("bucket", "beta-two"),
    )
    report = scan(engine, data)
    assert own_rows(report, referred) == {(True, "")}
    assert_definite_not_own(report, "Other")


@pytest.mark.parametrize(
    ("resource_type", "properties"),
    [
        ("AWS::SQS::Queue", {}),
        ("AWS::SNS::Topic", {}),
        ("AWS::SSM::Parameter", {"Type": "String", "Name": "beta-two", "Value": "v"}),
    ],
    ids=["queue", "topic", "parameter"],
)
def test_a_ref_whose_return_the_identity_table_does_not_say_could_be_any_text(
    engine: HybridEngine, resource_type: str, properties: Json
) -> None:
    """A ``Ref`` returns the physical id of a resource, which for some types is its name (a
    parameter store entry's, review V7a's M2) and for others another text (a queue's URL, a
    topic's ARN). The identity table has no row for these types, so the scan does not know
    which, nor which property holds the name: the value could be any text, and the bucket,
    which a parameter named ``beta-two`` would name, is of undetermined owner (ACCESS-19).
    Before, such a ``Ref`` settled the value, and the bucket was a definite path."""
    data = stack(
        {"X": {"Ref": "Thing"}},
        Thing={"Type": resource_type, "Properties": properties},
        Other=resource("bucket", "beta-two"),
    )
    assert_undetermined(scan(engine, data), "Other", built("Thing", "Other"))


@pytest.mark.parametrize("resource_type", ["Custom::Thing", "AWS::CloudFormation::CustomResource"])
def test_the_ref_of_a_custom_resource_could_be_any_text(
    engine: HybridEngine, resource_type: str
) -> None:
    """The provider of a custom resource chooses its physical id."""
    custom = {"Type": resource_type, "Properties": {"ServiceToken": "arn:aws:lambda:x"}}
    data = stack({"X": {"Ref": "Thing"}}, Thing=custom, Other=resource("bucket", "beta-two"))
    assert_undetermined(scan(engine, data), "Other", built("Thing", "Other"))


def test_an_attribute_that_is_no_identifier_could_be_any_text(engine: HybridEngine) -> None:
    """``!GetAtt Logs.DomainName`` is a host name built from the bucket's name: not an
    identifier the identity table lists, so what of it a name could be is not ruled out."""
    data = stack(
        {"X": get_att("Logs", "DomainName")},
        Logs=resource("bucket", None),
        Other=resource("bucket", "beta-two"),
    )
    report = scan(engine, data)
    assert own_rows(report, "Logs") == {(True, "")}
    assert_undetermined(report, "Other", built("Logs", "Other"))


def test_which_reads_name_their_node() -> None:
    data = stack(
        {"X": "x"},
        Rand=CUSTOM,
        Logs=resource("bucket", None),
        Repo={"Type": "AWS::ECR::Repository", "Properties": {"RepositoryName": "agents"}},
    )
    graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data))

    def names(read: ir.Read, graph: InfraGraph, *, uri: bool = False) -> bool:
        """Whether the read is of an identifier of the node it reads."""
        return access_adapters.read_identity(read, graph, uri=uri) is not None

    get = ir.Access.GET_ATT
    assert names(ir.NodeAttribute("Logs", "", ir.Access.REF), graph)
    assert names(ir.NodeAttribute("Logs", "Arn", get), graph)
    assert not names(ir.NodeAttribute("Logs", "DomainName", get), graph)
    assert not names(ir.NodeAttribute("Rand", "Value", get), graph)
    assert not names(ir.NodeAttribute("Nowhere", "Arn", get), graph)
    assert not names(ir.AnyInstance("Logs"), graph)
    assert not names(ir.NodeAttribute("Repo", "RepositoryUri", get), graph)
    assert names(ir.NodeAttribute("Repo", "RepositoryUri", get), graph, uri=True)


# -- A container URI in a template -----------------------------------------------------------


def repository(name: str) -> Json:
    return {"Type": "AWS::ECR::Repository", "Properties": {"RepositoryName": name}}


@pytest.mark.parametrize(
    "uri",
    [
        sub("${Repo.RepositoryUri}:latest"),
        sub("${AWS::AccountId}.dkr.ecr.${AWS::Region}.amazonaws.com/${Repo}:latest"),
    ],
    ids=["uri-attribute", "name"],
)
def test_a_reference_that_names_the_repository_settles_the_uri(
    engine: HybridEngine, uri: Json
) -> None:
    data = with_uri(stack({}, Repo=repository("agents"), Other=repository("other")), uri)
    report = scan(engine, data)
    assert own_rows(report, "Repo") == {(True, "")}
    assert_definite_not_own(report, "Other")


def test_a_host_the_scan_does_not_evaluate_before_a_reference(engine: HybridEngine) -> None:
    """The URI CDK writes for a repository of the stack: a host taken out of the
    repository's ARN with ``Fn::Select`` and ``Fn::Split``, which the scan does not
    evaluate, and the repository's name by ``Ref``. The reference names the repository; a
    host that could be any text could hold a ``/``, so the URI could pull from a
    repository whose name ends in ``/`` and that name, and from no other."""
    arn = get_att("Repo", "Arn")
    uri = {
        "Fn::Join": [
            "",
            [
                {"Fn::Select": [4, {"Fn::Split": [":", arn]}]},
                ".dkr.ecr.",
                {"Fn::Select": [3, {"Fn::Split": [":", arn]}]},
                ".",
                {"Ref": "AWS::URLSuffix"},
                "/",
                {"Ref": "Repo"},
                ":latest",
            ],
        ]
    }
    data = with_uri(
        stack(
            {},
            Repo=repository("agents"),
            Other=repository("other"),
            Team=repository("team/agents"),
        ),
        uri,
    )
    report = scan(engine, data)
    assert own_rows(report, "Repo") == {(True, "")}
    assert_definite_not_own(report, "Other")
    text = (
        "The container URI of Agent names its repository by a value which is not known "
        "(built with an intrinsic function that is not evaluated (Fn::Select)), and Team "
        "states a name that value could be, so whether Team is the agent's own cannot be "
        "told, and it is taken not to be."
    )
    assert_undetermined(report, "Team", text)


def test_a_repository_part_with_text_beside_a_reference(engine: HybridEngine) -> None:
    """``.../${Repo}-cache``: the reference names Repo; the repository the URI pulls from
    ends in ``-cache``, which ``agents-cache`` could be and ``other`` cannot."""
    uri = sub(HOST + "/${Repo}-cache:latest")
    data = with_uri(
        stack(
            {},
            Repo=repository("agents"),
            Cache=repository("agents-cache"),
            Other=repository("other"),
        ),
        uri,
    )
    report = scan(engine, data)
    text = (
        "The container URI of Agent names its repository by a value which is built from an "
        "attribute of Repo, and Cache states a name that value could be, so whether Cache is "
        "the agent's own cannot be told, and it is taken not to be."
    )
    assert_undetermined(report, "Cache", text)
    assert_definite_not_own(report, "Other")


# -- A Terraform plan ------------------------------------------------------------------------

RANDOM = "random_id.suffix"
READS_RANDOM = {"references": [f"{RANDOM}.hex", RANDOM]}
AFTER_APPLY = (
    "known only after apply; the plan JSON records what the expression refers to, not its text"
)


def random_id() -> Json:
    return instance(RANDOM, {"byte_length": 4}, {"hex": True, "id": True, "b64_std": True})


def reading(reads: Json, *instances: Json) -> Json:
    """A runtime whose variable X is known only after apply and reads ``reads``, beside
    ``instances``."""
    configuration = {RUNTIME: {"environment_variables": {"X": reads}}}
    return plan([*agent({}, {"X": True}), *instances], configuration)


def after_apply(target: str) -> str:
    return (
        f"The environment variable X of {RUNTIME} holds a value which is not known "
        f"({AFTER_APPLY}), and {target} states a name that value could be, so whether "
        f"{target} is the agent's own cannot be told, and it is taken not to be."
    )


def test_in_a_plan_a_value_that_reads_a_random_id_could_be_a_stated_name(
    engine: HybridEngine,
) -> None:
    """V6's repro: the value reads ``random_id.suffix``, and the bucket's name is stated."""
    report = analyze_plan(engine, reading(READS_RANDOM, random_id(), bucket("beta-two")))
    assert_undetermined(
        report, "aws_s3_bucket.beta_two", after_apply("aws_s3_bucket.beta_two"), RUNTIME
    )


def test_in_a_plan_a_value_that_reads_a_node_is_unstated_whatever_it_reads(
    engine: HybridEngine,
) -> None:
    """The value reads the id of a memory: the memory is the agent's own by the
    reference, and the plan does not say that the value is that id."""
    memory = instance(
        "aws_bedrockagentcore_memory.notes",
        {
            "name": "notes",
            "id": "notes-AbCdEf1234",
            "arn": f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:memory/notes-AbCdEf1234",
        },
    )
    reads = {
        "references": ["aws_bedrockagentcore_memory.notes.id", "aws_bedrockagentcore_memory.notes"]
    }
    report = analyze_plan(engine, reading(reads, memory, bucket("beta-two")))
    assert_undetermined(
        report, "aws_s3_bucket.beta_two", after_apply("aws_s3_bucket.beta_two"), RUNTIME
    )


def test_which_plan_parts_are_unstated() -> None:
    """A part known only after apply could be any text, whatever it reads."""
    for reads in (
        (),
        (ir.NodeAttribute("aws_bedrockagentcore_memory.notes", "id"),),
        (ir.AnyInstance("aws_bedrockagentcore_memory.notes"),),
        (ir.Unfollowed(ir.UnknownReason.LOCAL_VALUE, "local.notes"),),
    ):
        part = ir.Unknown(ir.UnknownReason.EXPRESSION_NOT_IN_PLAN, reads=reads)
        assert access_adapters.unstated_part(part)
    assert access_adapters.unstated_part(ir.NodeAttribute("Logs"))


def test_in_a_plan_a_uri_that_reads_a_random_id_could_pull_from_a_stated_repository(
    engine: HybridEngine,
) -> None:
    """V6's repro for the container URI: it reads ``random_id.suffix``."""
    pull = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": [
                        "ecr:BatchGetImage",
                        "ecr:GetDownloadUrlForLayer",
                        "ecr:GetAuthorizationToken",
                    ],
                    "Resource": "*",
                }
            ],
        }
    )
    instances = agent({})
    for item in instances:
        if item["address"] == "aws_iam_role.agent":
            item["after"]["inline_policy"] = [{"name": "access", "policy": pull}]
        if item["address"] == RUNTIME:
            item["after"]["agent_runtime_artifact"] = [
                {"code_configuration": [], "container_configuration": [{}]}
            ]
            item["unknown"]["agent_runtime_artifact"] = [
                {"code_configuration": [], "container_configuration": [{"container_uri": True}]}
            ]
    repository = instance(
        "aws_ecr_repository.agents",
        {
            "name": "agents",
            "arn": f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/agents",
            "registry_id": ACCOUNT,
            "repository_url": f"{ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com/agents",
            "id": "agents",
        },
    )
    configuration = {
        RUNTIME: {
            "agent_runtime_artifact": [
                {"container_configuration": [{"container_uri": READS_RANDOM}]}
            ]
        }
    }
    report = analyze_plan(engine, plan([*instances, random_id(), repository], configuration))
    target = "aws_ecr_repository.agents"
    text = (
        f"The container URI of {RUNTIME} names its repository by a value which is not known "
        f"({AFTER_APPLY}), and {target} states a name that value could be, so whether {target} "
        "is the agent's own cannot be told, and it is taken not to be."
    )
    assert_undetermined(report, target, text, RUNTIME)

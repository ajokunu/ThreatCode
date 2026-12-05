"""A lone resource whose name the input does not state (ACCESS-15, review V5a's F2).

A literal value of an agent's environment names a resource of a kind only where it is
the resource's name, id or ARN and no other resource of the kind could carry the same
text (``access.StatedNames.matched_with``). Where no resource of the kind states the
text at all, nothing was matched, and before this every resource of the kind was taken
for certain not to be the agent's own, even one whose name is a parameter,
``${AWS::StackName}-one``, a value known only after apply or not set at all, which
could be the very text the agent holds: its paths were definite "which is not its own".

The input proves a resource not to be the agent's own only where no value its name
could take equals what the agent holds. Such a resource is now of undetermined owner,
as the rival of a match is (ACCESS-14): what the agent can do to it is conditional at
most, under a ``not_own`` assumption, and its reach row says so in ``own_undetermined``
(``access.Rivals``, ``access.Unmatched``). "Could equal" is the predicate of the rival
rule: the kind's vendored name pattern admits the text
(``access_adapters.name_could_be_text``) and the known parts of the name allow it
(``access.name_could_be``); the resource's id and ARN, which the input does not state
either, are not compared, as they are not for a rival. A value the pattern refuses, a
name whose known parts cannot be the text, and a kind of which a resource states the
text (the rule of the match decides there) leave the resource as it was.

A name that CloudFormation or Terraform makes when none is given is taken to have no
documented form a value could be checked against, so it could be any name the kind's
pattern admits. The pages that would settle it (the CloudFormation property pages of
each type and its page on the Name type, and the Terraform AWS provider's resource
pages) were not read for this work, which ran without a network; the vendored schemas
carry no descriptions.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_access_findings import (
    TOKEN,
    allow,
    get_att,
    paths,
    repository,
    role,
    runtime,
    scan,
    template,
)
from tests.test_agentcore.test_access_own_undetermined import (
    BILLING,
    COMPUTED,
    SECRET,
    SUPPORT_MEMORY,
    analyze,
    computed_name,
    graph_of,
    plan_of,
)
from tests.test_agentcore.test_access_own_undetermined import allow as allow_in_plan
from threatcode.agentcore import access
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import AgentBlastRadius, Reach, ThreatReport
from threatcode.models.threat import AssumptionKind, PathAssumption, ReachCertainty

Json = dict[str, Any]

PARAMETER = "which is not known (a template parameter, set when the stack is deployed (P))"
STACK_NAME = "which holds AWS::StackName, set when the stack is deployed"
NOT_SET = "which the input does not set, so AWS makes one when it creates the resource"
# Every action a target of the kinds below is reached by, on every resource
EVERYTHING = allow(
    [
        "bedrock-agentcore:GetEvent",
        "bedrock-agentcore:ListEvents",
        "bedrock-agentcore:CreateEvent",
        "bedrock-agentcore:GetResourceOauth2Token",
        "secretsmanager:GetSecretValue",
        "s3:GetObject",
        "dynamodb:GetItem",
        "ecr:BatchGetImage",
        "ecr:GetDownloadUrlForLayer",
    ],
    "*",
)
KINDS: dict[str, tuple[str, str, Json]] = {
    "memory": ("AWS::BedrockAgentCore::Memory", "Name", {"EventExpiryDuration": 30}),
    "secret": ("AWS::SecretsManager::Secret", "Name", {}),
    "oauth": (
        "AWS::BedrockAgentCore::OAuth2CredentialProvider",
        "Name",
        {"CredentialProviderVendor": "GithubOauth2"},
    ),
    "bucket": ("AWS::S3::Bucket", "BucketName", {}),
    "table": (
        "AWS::DynamoDB::Table",
        "TableName",
        {
            "KeySchema": [{"AttributeName": "k", "KeyType": "HASH"}],
            "AttributeDefinitions": [{"AttributeName": "k", "AttributeType": "S"}],
            "BillingMode": "PAY_PER_REQUEST",
        },
    ),
}
# A text every one of the kinds' name patterns admits
VALUE = "alpha_one"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def resource(kind: str, name: object) -> Json:
    """A resource of ``kind`` whose name is ``name``; None for one that sets none."""
    resource_type, prop, base = KINDS[kind]
    properties = dict(base)
    if name is not None:
        properties[prop] = name
    return {"Type": resource_type, "Properties": properties}


def stack(environment: Json, **resources: Json) -> Json:
    """One agent with a role of its own that reaches every resource of the kinds above,
    the environment it is given, the resources beside it, and the parameter ``P``."""
    data = template(Role=role(EVERYTHING, TOKEN), Agent=runtime("Role", **environment), **resources)
    data["Parameters"] = {"P": {"Type": "String"}}
    return data


def sentence(target: str, why: str, variable: str = "X", agent: str = "Agent") -> str:
    return (
        f"The environment variable {variable} of {agent} holds a text that no resource of "
        f"the same kind as {target} states as its name, id or ARN, and {target} could have "
        f"that text as its name, {why}, so whether {target} is the agent's own cannot be "
        "told, and it is taken not to be."
    )


def rows(report: ThreatReport, target: str, agent: str = "Agent") -> list[Reach]:
    (radius,) = [entry for entry in report.agent_blast_radius if entry.agent == agent]
    assert isinstance(radius, AgentBlastRadius)
    found = [row for row in radius.reach if row.target == target]
    assert found, target
    return found


def doubts(threat: Any) -> list[PathAssumption]:
    return [
        assumption
        for hop in threat.agent_path.hops
        for assumption in hop.assumptions
        if assumption.kind is AssumptionKind.NOT_OWN
    ]


def path_threats(report: ThreatReport, target: str, agent: str = "Agent") -> list[Any]:
    return [
        threat
        for threat in report.threats
        if threat.agent_path is not None
        and threat.agent_path.entry == agent
        and threat.agent_path.target == target
    ]


def assert_undetermined(report: ThreatReport, target: str, text: str, agent: str = "Agent") -> None:
    """Every path of ``agent`` to ``target`` is conditional, under one ``not_own``
    assumption on its last hop whose text is ``text``, in a finding that says the target
    may not be the agent's own; every reach row to it is conditional, not own, and holds
    the same sentence in ``own_undetermined``."""
    found = path_threats(report, target, agent)
    assert found, target
    for threat in found:
        assert threat.agent_path.certainty is ReachCertainty.CONDITIONAL, (
            threat.agent_path.capability
        )
        assert threat.confidence == 0.6
        (doubt,) = doubts(threat)
        assert (doubt.subject, doubt.text) == (target, text)
        assert doubt in threat.agent_path.hops[-1].assumptions
        assert "may not be its own" in threat.title
    for row in rows(report, target, agent):
        assert (row.own, row.certainty) == (False, ReachCertainty.CONDITIONAL), row.capability
        assert row.own_undetermined == text
        assert row.own_named_by == ()


def assert_definite_not_own(report: ThreatReport, target: str, agent: str = "Agent") -> None:
    """What the old rule gave every such resource: definite paths, not own, no doubt."""
    found = path_threats(report, target, agent)
    assert found, target
    for threat in found:
        assert threat.agent_path.certainty is ReachCertainty.DEFINITE, threat.agent_path.capability
        assert threat.confidence == 1.0
        assert not doubts(threat)
        assert "is not its own" in threat.title
    for row in rows(report, target, agent):
        assert (row.own, row.certainty, row.own_undetermined) == (
            False,
            ReachCertainty.DEFINITE,
            "",
        )


# -- Each kind of review V5a's list, its name a parameter ----------------------------------------


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_lone_resource_named_by_a_parameter_is_of_undetermined_owner(
    engine: HybridEngine, kind: str
) -> None:
    report = scan(engine, stack({"X": VALUE}, Target=resource(kind, {"Ref": "P"})))
    assert_undetermined(report, "Target", sentence("Target", PARAMETER))


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_lone_resource_of_another_stated_name_is_not_the_agent_s_own(
    engine: HybridEngine, kind: str
) -> None:
    """The control: a name the input states, which is not the value, proves the
    resource not to be the agent's own."""
    report = scan(engine, stack({"X": VALUE}, Target=resource(kind, "beta_two")))
    assert_definite_not_own(report, "Target")


# -- Each form of a name the input does not state ------------------------------------------------


def test_a_name_with_the_stack_name_that_could_be_the_value(engine: HybridEngine) -> None:
    name = {"Fn::Sub": "${AWS::StackName}_one"}
    report = scan(engine, stack({"X": VALUE}, Target=resource("memory", name)))
    assert_undetermined(report, "Target", sentence("Target", STACK_NAME))


def test_a_name_with_the_stack_name_whose_known_part_is_not_the_value(
    engine: HybridEngine,
) -> None:
    name = {"Fn::Sub": "${AWS::StackName}_two"}
    report = scan(engine, stack({"X": VALUE}, Target=resource("memory", name)))
    assert_definite_not_own(report, "Target")


@pytest.mark.parametrize("kind", ["bucket", "table", "secret"])
def test_a_name_aws_makes_could_be_any_name(engine: HybridEngine, kind: str) -> None:
    """CloudFormation makes a name for a bucket, a table or a secret it is given none
    for, in a form taken to be undocumented (the module's docstring), so it could be
    the value."""
    report = scan(engine, stack({"X": "alpha-one"}, Target=resource(kind, None)))
    assert_undetermined(report, "Target", sentence("Target", NOT_SET))


def test_a_name_aws_makes_is_still_a_name_of_its_kind(engine: HybridEngine) -> None:
    """A memory's name holds no hyphen (its vendored pattern): no name AWS makes for it
    can be ``alpha-one``, and one can be ``alpha_one``."""
    admitted = scan(engine, stack({"X": "alpha_one"}, Target=resource("memory", None)))
    assert_undetermined(admitted, "Target", sentence("Target", NOT_SET))
    refused = scan(engine, stack({"X": "alpha-one"}, Target=resource("memory", None)))
    assert_definite_not_own(refused, "Target")


def holds(plan: Json, address: str, variable: str, text: str) -> None:
    """The environment variable ``variable`` of the runtime at ``address`` holds ``text``,
    stated in the plan (a collector withholds a value that names nothing it collected)."""
    for item in (
        *plan["resource_changes"],
        *plan["planned_values"]["root_module"]["resources"],
    ):
        if item["address"] != address:
            continue
        values = item["change"]["after"] if "change" in item else item["values"]
        values["environment_variables"][variable] = text
        if "change" in item:
            item["change"]["after_unknown"].get("environment_variables", {}).pop(variable, None)


def test_a_name_computed_in_a_plan_could_be_the_value() -> None:
    """The billing agent's ``MEMORY_ID`` holds a text that no memory states; the support
    memory's name is known only after apply."""
    plan = plan_of()
    holds(plan, BILLING, "MEMORY_ID", "archive_notes")
    assert_definite_not_own(analyze(graph_of(plan)), SUPPORT_MEMORY, BILLING)
    computed_name(plan, SUPPORT_MEMORY)
    report = analyze(graph_of(plan))
    assert_undetermined(
        report,
        SUPPORT_MEMORY,
        sentence(SUPPORT_MEMORY, f"which is not known ({COMPUTED})", "MEMORY_ID", BILLING),
        BILLING,
    )


# -- What leaves a resource as it was ------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "value"),
    [("memory", "alpha-one"), ("memory", "alpha.one"), ("oauth", "alpha.one")],
)
def test_a_value_the_kind_s_name_pattern_refuses(
    engine: HybridEngine, kind: str, value: str
) -> None:
    report = scan(engine, stack({"X": value}, Target=resource(kind, {"Ref": "P"})))
    assert_definite_not_own(report, "Target")


def test_a_value_that_is_not_text_is_the_mirror_s_to_decide(engine: HybridEngine) -> None:
    """A value whose text the input does not state is no literal of this rule: another
    parameter could be the bucket's name all the same, which the mirror of this rule says
    (ACCESS-16, ``test_access_own_unstated``), with a sentence of its own."""
    data = stack({"X": {"Ref": "Q"}}, Target=resource("bucket", {"Ref": "P"}))
    data["Parameters"]["Q"] = {"Type": "String"}
    assert_undetermined(
        scan(engine, data),
        "Target",
        "The environment variable X of Agent holds a value which is not known (a template "
        "parameter, set when the stack is deployed (Q)), and Target could have that value "
        f"as its name, {PARAMETER}, so whether Target is the agent's own cannot be told, "
        "and it is taken not to be.",
    )


def test_where_a_resource_states_the_text_the_rule_of_the_match_decides() -> None:
    """``MEMORY_ID`` of the billing agent holds the ARN of the secret, which names it; a
    second secret whose name and ARN are known only after apply could not be called by
    that ARN (a name never rivals a match by ARN), and stays definite, although nothing
    in the vendored data rules out a secret's name holding colons."""
    plan = plan_of()
    (change,) = (item for item in plan["resource_changes"] if item["address"] == SECRET)
    arn = change["change"]["after"]["arn"]
    holds(plan, BILLING, "MEMORY_ID", arn)
    allow_in_plan(plan, "secretsmanager:GetSecretValue")
    other = "aws_secretsmanager_secret.other"
    for listed, values_of in (
        (plan["resource_changes"], lambda item: item["change"]["after"]),
        (plan["planned_values"]["root_module"]["resources"], lambda item: item["values"]),
    ):
        (item,) = (item for item in listed if item["address"] == SECRET)
        copied = copy.deepcopy(item)
        copied["address"], copied["name"] = other, "other"
        values = values_of(copied)
        for attribute in ("name", "arn", "id"):
            values.pop(attribute, None)
        if "change" in copied:
            copied["change"]["actions"] = ["create"]
            copied["change"]["before"] = None
            copied["change"]["after_unknown"].update(name=True, arn=True, id=True)
        listed.append(copied)
    report = analyze(graph_of(plan))
    secret_rows = rows(report, SECRET, BILLING)
    assert {row.own for row in secret_rows} == {True}
    assert {row.own_undetermined for row in rows(report, other, BILLING)} == {""}
    assert {row.certainty for row in rows(report, other, BILLING)} == {ReachCertainty.DEFINITE}
    # Its name could be that text by the predicate alone: the match is what decides
    names = access.StatedNames(only_scope(graph_of(plan)))
    assert names.could_have_as_name(other, arn) is True
    assert SECRET in dict.fromkeys(address for address, _ in names.named_with(arn))


def test_a_match_of_another_kind_leaves_a_bucket_whose_name_is_not_stated_undetermined(
    engine: HybridEngine,
) -> None:
    """Names of one kind settle names of that kind: the value names the memory, and a
    bucket whose name AWS makes could have it too."""
    data = stack({"X": VALUE}, Notes=resource("memory", VALUE), Data=resource("bucket", None))
    report = scan(engine, data)
    assert {row.own for row in rows(report, "Notes")} == {True}
    assert_undetermined(report, "Data", sentence("Data", NOT_SET))


def test_a_resource_another_value_names_stays_the_agent_s_own(engine: HybridEngine) -> None:
    data = stack(
        {"X": VALUE, "Y": {"Ref": "Target"}},
        Target=resource("bucket", {"Ref": "P"}),
    )
    report = scan(engine, data)
    assert {(row.own, row.own_undetermined) for row in rows(report, "Target")} == {(True, "")}
    assert not path_threats(report, "Target")


def test_two_variables_that_hold_the_text_are_both_named(engine: HybridEngine) -> None:
    report = scan(engine, stack({"A": VALUE, "B": VALUE}, Target=resource("bucket", None)))
    text = (
        "The environment variables A and B of Agent hold a text that no resource of the same "
        "kind as Target states as its name, id or ARN, and Target could have that text as its "
        f"name, {NOT_SET}, so whether Target is the agent's own cannot be told, and it is "
        "taken not to be."
    )
    assert_undetermined(report, "Target", text)


# -- The repository a container URI pulls from ---------------------------------------------------


def test_a_repository_whose_name_is_not_stated_could_be_the_one_the_image_is_in(
    engine: HybridEngine,
) -> None:
    """The runtime pulls ``agents``, which no repository of the input states."""
    spare = repository("placeholder")
    spare["Properties"]["RepositoryName"] = {"Ref": "P"}
    report = scan(engine, stack({}, Spare=spare))
    assert_undetermined(
        report,
        "Spare",
        "The container URI of Agent names a repository by a text that matches no repository "
        f"of the input, and Spare could have that text as its name, {PARAMETER}, so "
        "whether Spare is the agent's own cannot be told, and it is taken not to be.",
    )
    control = scan(engine, stack({}, Spare=repository("cache")))
    assert_definite_not_own(control, "Spare")


def test_a_repository_part_over_the_length_cap_leaves_nothing_undetermined(
    engine: HybridEngine,
) -> None:
    """A repository part longer than any repository name names no repository
    (``StatedNames.pulled_with``), and no repository could be the one it means."""
    spare = repository("placeholder")
    spare["Properties"]["RepositoryName"] = {"Ref": "P"}
    data = stack({}, Spare=spare)
    artifact = data["Resources"]["Agent"]["Properties"]["AgentRuntimeArtifact"]
    artifact["ContainerConfiguration"]["ContainerUri"] = (
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/" + "a" * 2049 + ":latest"
    )
    assert_definite_not_own(scan(engine, data), "Spare")


def test_an_environment_value_never_makes_a_repository_of_the_image(
    engine: HybridEngine,
) -> None:
    """A repository is compared with the container URI and with the environment like any
    other kind, but the URI is compared with nothing but repositories."""
    data = stack({}, Data=resource("bucket", None))
    assert_definite_not_own(scan(engine, data), "Data")


# -- Beside what a snapshot did not collect ------------------------------------------------------


def test_what_was_not_collected_is_said_first(tmp_path: Path) -> None:
    """The billing agent's ``API_TOKEN`` was withheld, and the support memory's name was
    not collected: the withheld value could be that name, and so could a literal value
    of the agent that no memory states. The sentence that says what was not collected
    stands, as it did before; the literal only says what nothing else does
    (``Ownership.doubt``)."""
    from tests.test_agentcore import test_access_own_references as own

    data = own._shared_wildcard_role("billing_memory-AbCdEf1234")
    (memory,) = (
        call
        for call in data["calls"]
        if call["operation"] == "GetMemory"
        and call["parameters"]["memoryId"] == "support_memory-GhIjKl5678"
    )
    (page,) = memory["result"]["pages"]
    del page["data"]["memory"]["name"]
    page["withheld"] = ["memory.name"]
    before = own._snapshot_scan(tmp_path, copy.deepcopy(data))
    (sentence,) = {
        row["own_undetermined"] for row in own._snapshot_rows(before, BILLING, SUPPORT_MEMORY)
    }
    assert "API_TOKEN" in sentence and "not collected" in sentence

    (runtime_call,) = (
        call
        for call in data["calls"]
        if call["operation"] == "GetAgentRuntime" and "billing" in json.dumps(call["parameters"])
    )
    (runtime_page,) = runtime_call["result"]["pages"]
    runtime_page["data"]["environmentVariables"]["NOTES"] = "archive_notes"
    report = own._snapshot_scan(tmp_path, data)
    found = own._snapshot_rows(report, BILLING, SUPPORT_MEMORY)
    assert {row["own_undetermined"] for row in found} == {sentence}
    assert {row["certainty"] for row in found} == {"conditional"}


# -- What goes on from such a resource -----------------------------------------------------------


SESSION = ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity", "sts:SetContext"]


def test_a_role_of_undetermined_owner_keeps_what_goes_on_from_it(engine: HybridEngine) -> None:
    """A role whose name AWS makes could have the text: the row of the hop into it is
    conditional, and the path that goes on through it to a secret it reads, which the
    input names otherwise, keeps its certainty."""
    admin = role(allow("secretsmanager:GetSecretValue", "*"))
    admin["Properties"]["AssumeRolePolicyDocument"] = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": get_att("Role", "Arn")}, "Action": SESSION}
        ],
    }
    data = template(
        Role=role(allow("sts:AssumeRole", get_att("Admin", "Arn"))),
        Agent=runtime("Role", X=VALUE),
        Admin=admin,
        Vault={"Type": "AWS::SecretsManager::Secret", "Properties": {"Name": "vault"}},
    )
    report = scan(engine, data)
    (assume,) = rows(report, "Admin")
    assert (assume.capability, assume.certainty, assume.own) == (
        "sts.assume",
        ReachCertainty.CONDITIONAL,
        False,
    )
    assert assume.own_undetermined == sentence("Admin", NOT_SET)
    (read,) = path_threats(report, "Vault")
    assert [hop.destination for hop in read.agent_path.hops] == ["Admin", "Vault"]
    assert read.agent_path.certainty is ReachCertainty.DEFINITE
    assert not doubts(read)


# -- The value is never written ------------------------------------------------------------------


CANARY = "sk_live_Canary0123456789"


@pytest.mark.parametrize("fmt", ["json", "markdown", "sarif", "bitbucket", "matrix", "diagram"])
def test_the_value_itself_is_in_no_output(tmp_path: Path, fmt: str) -> None:
    """An environment value can be a secret: the sentence names the variable, never what
    it holds."""
    path = tmp_path / "template.json"
    path.write_text(
        json.dumps(stack({"API_KEY": CANARY}, Target=resource("bucket", None))), encoding="utf-8"
    )
    result = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "--format", fmt])
    assert result.exit_code == 1, result.output
    assert "API_KEY" in result.stdout or fmt in ("matrix", "diagram", "bitbucket")
    assert CANARY not in result.stdout + result.stderr
    if fmt == "json":
        (row,) = (
            row
            for radius in json.loads(result.stdout)["agent_blast_radius"]
            for row in radius["reach"]
            if row["target"] == "Target"
        )
        assert row["own_undetermined"] == sentence("Target", NOT_SET, "API_KEY")


# -- The record ----------------------------------------------------------------------------------


def test_a_value_is_held_by_variables_or_by_the_uri() -> None:
    with pytest.raises(ValueError, match="held by"):
        access.Unmatched("x", frozenset())
    with pytest.raises(ValueError, match="held by"):
        access.Unmatched("x", frozenset(), variables=("X",), container_uri=True)


def test_the_paths_of_the_reviewer_s_cases(engine: HybridEngine) -> None:
    """Review V5a's three forms beside one another, through the paths of the report."""
    data = stack(
        {"X": "alpha-one"},
        One=resource("bucket", {"Ref": "P"}),
        Two=resource("bucket", {"Fn::Sub": "${AWS::StackName}-one"}),
        Three=resource("bucket", None),
        Four=resource("bucket", "beta-two"),
    )
    found = {(path[1], path[4]) for path in paths(scan(engine, data)) if path[2] == "data.read"}
    assert found == {
        ("One", "conditional"),
        ("Two", "conditional"),
        ("Three", "conditional"),
        ("Four", "definite"),
    }

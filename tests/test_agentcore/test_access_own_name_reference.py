"""A value that is one reference to a resource's name (ACCESS-19, M2 and m1 of review V7a).

A value that was, as a whole, one reference to an identifier of a resource settled what the
value is for every target. For an ARN or an id that is sound: no other resource of the input
has that text. For a name it is not: review V7a's ``TableName: !Ref P`` with ``X: !Ref T1``
left a bucket named ``beta-two`` a definite path that is not the agent's own, where the
table's name, and so the value, could be ``beta-two``; and with the table and the bucket
both named ``beta-two``, ``X: !Ref T1`` left the bucket definite while ``X: beta-two`` and the
Terraform plan made it the agent's own. A Lambda function's ``Ref`` and a parameter store
entry's behaved alike.

The rule (``access_adapters.name_reference``, ``access_adapters.text_of``,
``access_adapters.unstated_value``): a lone reference names the resource it references, the
agent's own by the reference, as before; for every other target it stands for that
resource's name: the name the input states, compared as a literal value is, or, where the
input does not state it, a value the input does not state, scoped by each kind's name
pattern. The same holds for the repository part of a container URI that is one reference to
a repository's name (m1: after a host that could be any text, only a repository whose name is
that name, or ends in ``/`` and that name, could be the one the URI pulls from).

A reference with text beside it in a container URI names nothing by itself (item 8, from
V7a's backlog): ``<host>/team/${R1}:latest`` names the repository ``team/<R1's name>``, not R1,
and made R1 the agent's own all the same, by the reference. Now such a read does not make
R1 the agent's own (``access_adapters.container_reads_beside_text``), and the URI is
compared with the text around it. A read that is, as a whole, the repository part, a read
inside a value whose text the input does not show (a plan's value known only after apply, an
intrinsic function the scan does not evaluate), and a plan's read of a URI it knows as text
that names the read repository, still name it.

Each template case is read from CloudFormation JSON and from YAML with the short-form
intrinsics. A Terraform plan holds the value as text where it knows it, and as a value known
only after apply otherwise; a snapshot holds text only. Both are the controls they were.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import get_att, sub
from tests.test_agentcore.test_access_own_choice_levels import FORMS, read
from tests.test_agentcore.test_access_own_unmatched import (
    assert_definite_not_own,
    assert_undetermined,
    path_threats,
    resource,
    rows,
    stack,
)
from tests.test_agentcore.test_access_own_unstated import given, with_uri
from tests.test_agentcore.test_access_region_rule import (
    RUNTIME,
    agent,
    analyze_plan,
    bucket,
    instance,
    plan,
)
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import OwnNamedBy, OwnNamedByKind, OwnNamedWith, ThreatReport

Json = dict[str, Any]

HOST = "123456789012.dkr.ecr.us-east-1.amazonaws.com"
PARAMETER = "which is not known (a template parameter, set when the stack is deployed (P))"
AWS_MAKES = "which the input does not set, so AWS makes one when it creates the resource"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def assert_own_by_reference(report: ThreatReport, target: str) -> None:
    """``target`` is the agent's own because its properties refer to it: no path, and no
    value named in its rows."""
    assert not path_threats(report, target)
    assert {(row.own, row.own_named_by, row.own_undetermined) for row in rows(report, target)} == {
        (True, (), "")
    }


def assert_own_by(report: ThreatReport, target: str, *named: OwnNamedBy) -> None:
    assert not path_threats(report, target)
    assert {(row.own, row.own_named_by, row.own_undetermined) for row in rows(report, target)} == {
        (True, named, "")
    }


BY_X = OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, "X", OwnNamedWith.NAME)


def stands_for(target: str, referred: str, why: str) -> str:
    return (
        f"The environment variable X of Agent holds a value which is the name of {referred}, "
        f"{why}, and {target} states a name that value could be, so whether {target} is the "
        "agent's own cannot be told, and it is taken not to be."
    )


def function(name: object) -> Json:
    properties: Json = {
        "Runtime": "python3.12",
        "Handler": "a.b",
        "Role": get_att("Role", "Arn"),
        "Code": {"ZipFile": "x"},
    }
    if name is not None:
        properties["FunctionName"] = name
    return {"Type": "AWS::Lambda::Function", "Properties": properties}


# -- An environment value --------------------------------------------------------------------


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize(
    ("name", "why"),
    [({"Ref": "P"}, PARAMETER), (None, AWS_MAKES)],
    ids=["parameter", "name-aws-makes"],
)
def test_a_reference_to_a_name_the_input_does_not_state_could_be_a_stated_name(
    engine: HybridEngine, form: str, name: object, why: str
) -> None:
    """V7a's M2: ``TableName: !Ref P`` (or none, which AWS makes) and ``X: !Ref T1``. The
    table is the agent's own by the reference; X is the table's name, which could be
    ``beta-two``, so whose the bucket is cannot be told."""
    data = stack(
        {"X": {"Ref": "T1"}}, T1=resource("table", name), R1=resource("bucket", "beta-two")
    )
    report = read(engine, data, form)
    assert_own_by_reference(report, "T1")
    assert_undetermined(report, "R1", stands_for("R1", "T1", why))


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("kind", ["table", "function"])
def test_a_reference_to_a_stated_name_is_that_text(
    engine: HybridEngine, form: str, kind: str
) -> None:
    """V7a's M2 with the same names: ``X: !Ref T1`` and a bucket named as T1 is. X holds the
    text ``beta-two``, which names the bucket as ``X: beta-two`` does; T1 is the agent's own
    by the reference, as before (the role reaches tables, and no function)."""
    referred = resource("table", "beta-two") if kind == "table" else function("beta-two")
    data = stack({"X": {"Ref": "T1"}}, T1=referred, R1=resource("bucket", "beta-two"))
    report = read(engine, data, form)
    if kind == "table":
        assert_own_by_reference(report, "T1")
    assert_own_by(report, "R1", BY_X)
    literal = stack({"X": "beta-two"}, T1=referred, R1=resource("bucket", "beta-two"))
    assert_own_by(read(engine, literal, form), "R1", BY_X)


@pytest.mark.parametrize("form", FORMS)
def test_a_reference_to_another_name_leaves_a_resource_of_another_name(
    engine: HybridEngine, form: str
) -> None:
    """The control: the table is named ``alpha-one``, which ``beta-two`` is not; and a
    memory, whose vendored name pattern refuses a hyphen, could not be that text whatever
    AWS names it."""
    data = stack(
        {"X": {"Ref": "T1"}},
        T1=resource("table", "alpha-one"),
        R1=resource("bucket", "beta-two"),
        Notes=resource("memory", None),
    )
    report = read(engine, data, form)
    assert_definite_not_own(report, "R1")
    assert_definite_not_own(report, "Notes")


@pytest.mark.parametrize("form", FORMS)
def test_a_resource_that_could_have_the_stated_name_is_a_rival(
    engine: HybridEngine, form: str
) -> None:
    """``X: !Ref T1`` holds ``beta-two`` as ``X: beta-two`` would, and a second table whose
    name is a parameter could have that name too: it is of undetermined owner, and T1 is
    the agent's own by the reference."""
    data = given(
        stack(
            {"X": {"Ref": "T1"}},
            T1=resource("table", "beta-two"),
            T3=resource("table", {"Ref": "Q"}),
        ),
        "Q",
    )
    report = read(engine, data, form)
    assert_own_by_reference(report, "T1")
    text = (
        "The environment variable X of Agent holds the name of T1, and T3 could have that text "
        "as its name, which is not known (a template parameter, set when the stack is deployed "
        "(Q)), so whether T3 is the agent's own cannot be told, and it is taken not to be."
    )
    assert_undetermined(report, "T3", text)


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize(
    "value", [get_att("T1", "Arn"), {"Ref": "Notes"}, get_att("Notes", "MemoryId")]
)
def test_a_reference_to_an_arn_or_an_id_still_settles_the_value(
    engine: HybridEngine, form: str, value: Json
) -> None:
    """The control: an ARN or an id is text that no other resource has; a memory's ``Ref``
    is its ARN. The bucket whose name AWS makes could not be that text."""
    data = stack(
        {"X": value},
        T1=resource("table", {"Ref": "P"}),
        Notes=resource("memory", "notes"),
        R1=resource("bucket", None),
    )
    assert_definite_not_own(read(engine, data, form), "R1")


@pytest.mark.parametrize("form", FORMS)
def test_an_option_of_a_choice_that_is_a_reference_to_a_name(
    engine: HybridEngine, form: str
) -> None:
    """Each option of ``Fn::If`` is a value of its own: an option that is ``!Ref T1`` holds
    T1's name, and with the other option naming the bucket as well, every option does."""
    choice = {"Fn::If": ["Prod", {"Ref": "T1"}, "beta-two"]}
    data = stack({"X": choice}, T1=resource("table", "beta-two"), R1=resource("bucket", "beta-two"))
    data["Conditions"] = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    assert_own_by(read(engine, data, form), "R1", BY_X)


# -- A Terraform plan holds the text, or a value known only after apply ----------------------

TABLE = "aws_dynamodb_table.t1"
READS_NAME = {"references": [f"{TABLE}.name", TABLE]}


def test_in_a_plan_a_known_name_is_the_text_it_holds(engine: HybridEngine) -> None:
    """The plan form of V7a's repro: the plan states the value as the text of the table's
    name, which names the bucket."""
    instances = [*agent({"X": "beta-two"}), bucket("beta-two")]
    instances.append(
        instance(TABLE, {"name": "beta-two", "id": "beta-two", "hash_key": "k", "arn": "x"})
    )
    report = analyze_plan(
        engine, plan(instances, {RUNTIME: {"environment_variables": {"X": READS_NAME}}})
    )
    assert {
        (row.own, row.own_undetermined) for row in rows(report, "aws_s3_bucket.beta_two", RUNTIME)
    } == {(True, "")}


def test_in_a_plan_a_name_known_only_after_apply_could_be_any_name(engine: HybridEngine) -> None:
    """The plan creates the table and knows its name only after apply: the value is one the
    input does not state, as every such value is (ACCESS-18, A-3)."""
    instances = [*agent({}, {"X": True}), bucket("beta-two")]
    instances.append(instance(TABLE, {"hash_key": "k"}, {"name": True, "id": True, "arn": True}))
    report = analyze_plan(
        engine, plan(instances, {RUNTIME: {"environment_variables": {"X": READS_NAME}}})
    )
    (sentence,) = {row.own_undetermined for row in rows(report, "aws_s3_bucket.beta_two", RUNTIME)}
    assert sentence.startswith(f"The environment variable X of {RUNTIME} holds a value which")


# -- A container URI -------------------------------------------------------------------------


def repository(name: object) -> Json:
    properties: Json = {} if name is None else {"RepositoryName": name}
    return {"Type": "AWS::ECR::Repository", "Properties": properties}


@pytest.mark.parametrize("form", FORMS)
def test_a_repository_part_that_is_a_reference_to_a_stated_name(
    engine: HybridEngine, form: str
) -> None:
    """``<host>/${R1}:latest``: the URI pulls from R1, the agent's own by the reference, and
    stands for the text ``agents``, which a repository whose name is a parameter could have
    as well; ``other`` could not."""
    data = given(
        with_uri(
            stack({}, R1=repository("agents"), R2=repository("other"), R3=repository({"Ref": "Q"})),
            sub(HOST + "/${R1}:latest"),
        ),
        "Q",
    )
    report = read(engine, data, form)
    assert_own_by_reference(report, "R1")
    assert_definite_not_own(report, "R2")
    text = (
        "The container URI of Agent pulls from R1, and R3 could have that text as its name, "
        "which is not known (a template parameter, set when the stack is deployed (Q)), so "
        "whether R3 is the agent's own cannot be told, and it is taken not to be."
    )
    assert_undetermined(report, "R3", text)


@pytest.mark.parametrize("form", FORMS)
def test_a_repository_part_that_is_a_reference_to_a_name_the_input_does_not_state(
    engine: HybridEngine, form: str
) -> None:
    """``<host>/${R1}:latest`` where R1's name is a parameter: the URI could pull from any
    repository whose name that parameter could be."""
    data = with_uri(
        stack({}, R1=repository({"Ref": "P"}), R2=repository("other")),
        sub(HOST + "/${R1}:latest"),
    )
    report = read(engine, data, form)
    assert_own_by_reference(report, "R1")
    text = (
        f"The container URI of Agent names its repository by a value which is the name of R1, "
        f"{PARAMETER}, and R2 states a name that value could be, so whether R2 is the agent's "
        "own cannot be told, and it is taken not to be."
    )
    assert_undetermined(report, "R2", text)


CDK_HOST_WHY = (
    "which is not known (built with an intrinsic function that is not evaluated (Fn::Select))"
)


def cdk_uri() -> Json:
    """The URI CDK writes for a repository of the stack: a host taken out of the repository's
    ARN with ``Fn::Select`` and ``Fn::Split``, which the scan does not evaluate, and the
    repository's name by ``Ref``."""
    arn = get_att("Repo", "Arn")
    return {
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


@pytest.mark.parametrize("form", FORMS)
def test_after_a_host_that_could_be_any_text_only_the_name_or_a_longer_one_ending_in_it(
    engine: HybridEngine, form: str
) -> None:
    """V7a's m1: docs/agentcore.md says that only a repository whose name ends in ``/`` and
    that name could be another one the URI pulls from, while ``team/other`` and ``agents/x``
    were of undetermined owner too: the code took the reference to be any text. The docs
    state the sound rule, and the code now follows it: the repository part is ``agents``,
    the name Repo's reference stands for, after a host that could hold a ``/``. Twin, a
    second repository named ``agents``, could be the one the URI pulls from where the host
    holds none."""
    data = with_uri(
        stack(
            {},
            Repo=repository("agents"),
            Other=repository("other"),
            TeamOther=repository("team/other"),
            AgentsX=repository("agents/x"),
            Team=repository("team/agents"),
            Twin=repository("agents"),
        ),
        cdk_uri(),
    )
    report = read(engine, data, form)
    assert_own_by_reference(report, "Repo")
    for definite in ("Other", "TeamOther", "AgentsX"):
        assert_definite_not_own(report, definite)
    for target in ("Team", "Twin"):
        text = (
            f"The container URI of Agent names its repository by a value {CDK_HOST_WHY}, and "
            f"{target} states a name that value could be, so whether {target} is the agent's "
            "own cannot be told, and it is taken not to be."
        )
        assert_undetermined(report, target, text)


@pytest.mark.parametrize("form", FORMS)
def test_after_a_host_that_could_be_any_text_a_name_the_input_does_not_state(
    engine: HybridEngine, form: str
) -> None:
    """The CDK URI of a repository whose name is a parameter: the repository part could be
    any name that parameter could be, after a host that could hold a ``/``."""
    data = with_uri(
        stack({}, Repo=repository({"Ref": "P"}), Other=repository("other")),
        cdk_uri(),
    )
    report = read(engine, data, form)
    assert_own_by_reference(report, "Repo")
    text = (
        f"The container URI of Agent names its repository by a value {CDK_HOST_WHY}, and Other "
        "states a name that value could be, so whether Other is the agent's own cannot be "
        "told, and it is taken not to be."
    )
    assert_undetermined(report, "Other", text)


# -- A reference with text beside it in a container URI (item 8) -----------------------------

BESIDE = {
    "sub": sub(HOST + "/team/${R1}:latest"),
    "join": {"Fn::Join": ["", [HOST + "/team/", {"Ref": "R1"}, ":latest"]]},
    "uri-and-more": sub("${R1.RepositoryUri}/sub:latest"),
}


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("uri", sorted(BESIDE))
def test_a_reference_with_text_beside_it_in_the_uri_names_nothing_by_itself(
    engine: HybridEngine, form: str, uri: str
) -> None:
    """V7a's backlog item: the URI names ``team/agents`` (or ``agents/sub``), and R1, named
    ``agents``, is not the repository it pulls from, so the reference does not make R1 the
    agent's own: what the agent can do to R1 is a definite path, as for any repository that
    is not its own. A repository whose name the URI could be is of undetermined owner."""
    data = with_uri(
        stack(
            {},
            R1=repository("agents"),
            R2=repository("other"),
            Team=repository("team/agents"),
            Sub=repository("agents/sub"),
        ),
        BESIDE[uri],
    )
    report = read(engine, data, form)
    assert_definite_not_own(report, "R1")
    assert_definite_not_own(report, "R2")
    pulled = "Sub" if uri == "uri-and-more" else "Team"
    (sentence,) = {row.own_undetermined for row in rows(report, pulled)}
    assert sentence.startswith("The container URI of Agent names its repository by a value which")


NAMES_BY_ITSELF = {
    "uri-attribute-and-tag": sub("${R1.RepositoryUri}:latest"),
    "uri-attribute": get_att("R1", "RepositoryUri"),
    "uri-attribute-and-digest": sub("${R1.RepositoryUri}@sha256:" + "a" * 64),
    "host-and-name": sub(HOST + "/${R1}:latest"),
    "pseudo-host-and-name": sub("${AWS::AccountId}.dkr.ecr.${AWS::Region}.amazonaws.com/${R1}:v1"),
    "one-option": {
        "Fn::If": ["Prod", sub(HOST + "/team/${R1}:latest"), sub("${R1.RepositoryUri}:latest")]
    },
}


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("uri", sorted(NAMES_BY_ITSELF))
def test_a_reference_that_is_the_repository_part_still_names_it(
    engine: HybridEngine, form: str, uri: str
) -> None:
    """The controls: where the reference is, as a whole, the repository part of the URI (or
    of an option of it), R1 is the agent's own by the reference, as before."""
    data = with_uri(
        stack({}, R1=repository("agents"), R2=repository("other")), NAMES_BY_ITSELF[uri]
    )
    data["Conditions"] = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    report = read(engine, data, form)
    assert_own_by_reference(report, "R1")
    if uri != "one-option":
        assert_definite_not_own(report, "R2")


@pytest.mark.parametrize("form", FORMS)
def test_a_reference_elsewhere_still_makes_the_repository_the_agent_s_own(
    engine: HybridEngine, form: str
) -> None:
    """The URI's reference names nothing by itself, and another property of the agent refers
    to R1 as well: R1 is the agent's own by that reference."""
    data = with_uri(stack({"REPO": {"Ref": "R1"}}, R1=repository("agents")), BESIDE["sub"])
    assert_own_by_reference(read(engine, data, form), "R1")


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("level", ["container-configuration", "artifact"])
def test_a_reference_recorded_above_the_uri(engine: HybridEngine, form: str, level: str) -> None:
    """An ``Fn::If`` above the URI records its reads at its own path: a read the URI shows
    with text beside it names nothing by itself there either, unless something else below
    that path reads R1 too."""
    team = {"ContainerUri": BESIDE["sub"]}
    other = {"ContainerUri": HOST + "/other:latest"}
    if level == "container-configuration":
        artifact: Json = {"ContainerConfiguration": choice(team, other)}
        sibling: Json = {"ContainerConfiguration": choice(team, other), "Extra": {"Ref": "R1"}}
    else:
        artifact = choice({"ContainerConfiguration": team}, {"ContainerConfiguration": other})
        sibling = choice(
            {"ContainerConfiguration": team, "Extra": {"Ref": "R1"}},
            {"ContainerConfiguration": other},
        )
    for value, own in ((artifact, False), (sibling, True)):
        data = stack({}, R1=repository("agents"), R2=repository("other"))
        data["Conditions"] = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
        data["Resources"]["Agent"]["Properties"]["AgentRuntimeArtifact"] = value
        report = read(engine, data, form)
        if own:
            assert_own_by_reference(report, "R1")
        else:
            assert_definite_not_own(report, "R1")


def choice(first: object, second: object) -> Json:
    return {"Fn::If": ["Prod", first, second]}


# The plan form: a repository whose name is known, so that a URI built from it is known text
PULL_ALL = json.dumps(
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


def plan_repository(address: str, name: str) -> Json:
    return instance(
        address,
        {
            "name": name,
            "arn": f"arn:aws:ecr:us-east-1:123456789012:repository/{name}",
            "registry_id": "123456789012",
            "repository_url": f"{HOST}/{name}",
            "id": name,
        },
    )


def uri_plan(uri: str | None, reads: list[str]) -> Json:
    """A plan whose runtime's URI is ``uri`` (None: known only after apply) and whose
    configuration says the URI reads ``reads``, beside repositories r1 (``agents``) and team
    (``team/agents``), and a role that may pull from every repository."""
    instances = agent({})
    for item in instances:
        if item["address"] == "aws_iam_role.agent":
            item["after"]["inline_policy"] = [{"name": "access", "policy": PULL_ALL}]
        if item["address"] == RUNTIME:
            configuration = {} if uri is None else {"container_uri": uri}
            item["after"]["agent_runtime_artifact"] = [
                {"code_configuration": [], "container_configuration": [configuration]}
            ]
            if uri is None:
                item["unknown"]["agent_runtime_artifact"] = [
                    {"code_configuration": [], "container_configuration": [{"container_uri": True}]}
                ]
    expressions = {
        "agent_runtime_artifact": [
            {"container_configuration": [{"container_uri": {"references": reads}}]}
        ]
    }
    repositories = [
        plan_repository("aws_ecr_repository.r1", "agents"),
        plan_repository("aws_ecr_repository.team", "team/agents"),
    ]
    return plan([*instances, *repositories], {RUNTIME: expressions})


R1_NAME = ["aws_ecr_repository.r1.name", "aws_ecr_repository.r1"]
R1_URL = ["aws_ecr_repository.r1.repository_url", "aws_ecr_repository.r1"]


def plan_rows(report: ThreatReport, target: str) -> set[tuple[bool, Any, tuple[OwnNamedBy, ...]]]:
    return {
        (row.own, row.certainty.value, row.own_named_by) for row in rows(report, target, RUNTIME)
    }


def test_in_a_plan_a_uri_known_as_text_decides_by_its_text(engine: HybridEngine) -> None:
    """V7a's backlog item in a plan: the plan knows the URI as ``<host>/team/agents:latest``
    and its configuration records that it reads r1's name. The text names ``team/agents``,
    which is the agent's own by the URI, and not r1."""
    report = analyze_plan(engine, uri_plan(f"{HOST}/team/agents:latest", R1_NAME))
    assert plan_rows(report, "aws_ecr_repository.r1") == {(False, "definite", ())}
    uri = (OwnNamedBy(OwnNamedByKind.CONTAINER_URI),)
    assert plan_rows(report, "aws_ecr_repository.team") == {(True, "definite", uri)}


def test_in_a_plan_a_uri_known_as_text_that_names_the_repository_read(engine: HybridEngine) -> None:
    """The control: the text names r1, which is the agent's own by the reference, as before,
    with no value named in its row."""
    report = analyze_plan(engine, uri_plan(f"{HOST}/agents:latest", R1_URL))
    assert plan_rows(report, "aws_ecr_repository.r1") == {(True, "definite", ())}


@pytest.mark.parametrize("reads", [R1_NAME, R1_URL], ids=["name", "url"])
def test_in_a_plan_a_uri_known_only_after_apply_keeps_what_it_reads(
    engine: HybridEngine, reads: list[str]
) -> None:
    """A plan records what an expression reads, not the text around it: r1 stays the
    agent's own by the reference (ACCESS-18, A-3), and the URI could pull from any
    repository whose name the value could be."""
    report = analyze_plan(engine, uri_plan(None, reads))
    assert plan_rows(report, "aws_ecr_repository.r1") == {(True, "definite", ())}
    assert {row.own for row in rows(report, "aws_ecr_repository.team", RUNTIME)} == {False}


@pytest.mark.parametrize("form", FORMS)
def test_a_host_the_scan_does_not_evaluate_before_text_beside_a_reference(
    engine: HybridEngine, form: str
) -> None:
    """The CDK host, read out of Repo's ARN by ``Fn::Select``, before ``team/${Repo}``: the
    repository part shows the text beside the reference, and what the host reads adds only
    to the text before it, so neither read makes Repo the agent's own."""
    uri = cdk_uri()
    parts = uri["Fn::Join"][1]
    parts[parts.index({"Ref": "Repo"}) - 1] = "/team/"
    data = with_uri(stack({}, Repo=repository("agents"), Team=repository("team/agents")), uri)
    report = read(engine, data, form)
    assert_definite_not_own(report, "Repo")
    (sentence,) = {row.own_undetermined for row in rows(report, "Team")}
    assert sentence.startswith("The container URI of Agent names its repository by a value which")

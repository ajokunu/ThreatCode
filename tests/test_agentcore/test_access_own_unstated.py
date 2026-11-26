"""A value of an agent that the input does not state (ACCESS-16, O-1, the mirror of review
V5a's F2).

ACCESS-15 made a resource whose name the input does not state of undetermined owner where
a literal value of the agent could be that name. The mirror was open: a value of the
agent that the input does not state, beside a resource whose identifier it does. A
template parameter, a value imported with ``Fn::ImportValue``, a value a plan knows only
after apply with no reference, and a value built with ``Fn::Sub``, ``Fn::Join`` or
``Fn::If`` with such a part, in an environment variable or in the container URI, named
nothing, and every resource the agent reached was "not its own" at full confidence, the
agent's own repository and memory among them.

The input proves a resource not to be the agent's own only where none of its identifiers
could be such a value. Where one could, whose the resource is cannot be told: what the
agent can do to it is conditional at most, under a ``not_own`` assumption that names the
variable or the URI and what of it the input does not state, never what it holds, and
its reach row says so in ``own_undetermined`` (``access.Unstated``,
``access.Rivals.unstated_doubt``). "Could be" is the predicate of ACCESS-15
(``access_adapters.form_could_be_name``, then the name or a stated id or ARN compared,
``access.StatedNames.could_carry_unstated``), with each pseudo parameter of a known form
(``AWS::Region``, ``AWS::AccountId``, ``AWS::Partition``, ``AWS::URLSuffix``) taken as what
it can be. An environment value bears on the resources of the input only, as a literal one
does; a container URI on repositories only, through its repository part: a URI whose host
and repository part are stated names its repository as a stated one does, whatever its
tag. A reference that settles the value, and a value that names a resource, decide as they
did.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import get_att, repository, scan, sub
from tests.test_agentcore.test_access_own_undetermined import (
    BILLING,
    BILLING_MEMORY,
    COMPUTED,
    REPOSITORY,
    SECRET,
    SUPPORT_MEMORY,
    analyze,
    graph_of,
    plan_of,
)
from tests.test_agentcore.test_access_own_unmatched import (
    NOT_SET,
    STACK_NAME,
    assert_definite_not_own,
    assert_undetermined,
    resource,
    rows,
    stack,
)
from threatcode.agentcore import access, access_adapters
from threatcode.agentcore.access_adapters import UnstatedValue
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam.policy import Known, PolicyValue, Unresolved
from threatcode.ir import values as ir
from threatcode.models.report import ThreatReport
from threatcode.models.threat import ReachCertainty

Json = dict[str, Any]

STATES = "Target states a name that value could be"
IMPORTED = "which is not known (imported from another stack with Fn::ImportValue (Shared))"
GIVEN = "which is not known (a template parameter, set when the stack is deployed (P))"
CHOSEN = "which is one of several, chosen when the input is deployed"
URI = "123456789012.dkr.ecr.us-east-1.amazonaws.com"
PSEUDO_HOST = "${AWS::AccountId}.dkr.ecr.${AWS::Region}.amazonaws.com"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def held(why: str, clause: str, target: str = "Target", variable: str = "X") -> str:
    return (
        f"The environment variable {variable} of Agent holds a value {why}, and {clause}, so "
        f"whether {target} is the agent's own cannot be told, and it is taken not to be."
    )


def pulled(why: str, clause: str, target: str) -> str:
    return (
        f"The container URI of Agent names its repository by a value {why}, and {clause}, so "
        f"whether {target} is the agent's own cannot be told, and it is taken not to be."
    )


def with_uri(data: Json, uri: object) -> Json:
    artifact = data["Resources"]["Agent"]["Properties"]["AgentRuntimeArtifact"]
    artifact["ContainerConfiguration"]["ContainerUri"] = uri
    return data


def given(data: Json, *names: str) -> Json:
    for name in names:
        data["Parameters"][name] = {"Type": "String"}
    return data


# -- Each form of an environment value the input does not state ---------------------------------


@pytest.mark.parametrize(
    ("value", "why"),
    [
        ({"Ref": "P"}, GIVEN),
        ({"Fn::ImportValue": "Shared"}, IMPORTED),
        (sub("${P}_two"), GIVEN),
        ({"Fn::Join": ["", [{"Ref": "P"}, "_two"]]}, GIVEN),
        ({"Fn::If": ["Prod", {"Ref": "P"}, "elsewhere"]}, CHOSEN),
        (sub("${AWS::StackName}_two"), STACK_NAME),
    ],
    ids=["parameter", "import", "sub", "join", "if", "stack-name"],
)
@pytest.mark.parametrize("kind", ["memory", "secret", "oauth", "bucket", "table"])
def test_a_value_the_input_does_not_state_could_be_a_stated_name(
    engine: HybridEngine, kind: str, value: Json, why: str
) -> None:
    data = stack({"X": value}, Target=resource(kind, "beta_two"))
    data["Conditions"] = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    assert_undetermined(scan(engine, data), "Target", held(why, STATES))


@pytest.mark.parametrize(
    "value",
    [
        sub("${P}_three"),
        {"Fn::Join": ["", ["three_", {"Ref": "P"}]]},
        sub("${AWS::StackName}_three"),
        {"Fn::If": ["Prod", sub("${P}_three"), "elsewhere"]},
    ],
    ids=["sub", "join", "stack-name", "if"],
)
def test_a_known_part_that_cannot_be_the_name_leaves_it_as_it_was(
    engine: HybridEngine, value: Json
) -> None:
    data = stack({"X": value}, Target=resource("bucket", "beta_two"))
    data["Conditions"] = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    assert_definite_not_own(scan(engine, data), "Target")


def test_a_name_the_input_does_not_state_either(engine: HybridEngine) -> None:
    """Both sides unknown: a bucket whose name AWS makes could be a parameter's text."""
    data = stack({"X": {"Ref": "P"}}, Target=resource("bucket", None))
    assert_undetermined(
        scan(engine, data),
        "Target",
        held(GIVEN, f"Target could have that value as its name, {NOT_SET}"),
    )


def test_the_kind_s_name_pattern_bears_on_the_known_parts(engine: HybridEngine) -> None:
    """A memory's name holds no hyphen: ``${P}-two`` is no memory's name, stated or not,
    not even ``beta-two``, which a template may state and which the text could spell; a
    bucket's name may hold one."""
    for name in ("beta-two", "beta_two", None):
        data = stack({"X": sub("${P}-two")}, Target=resource("memory", name))
        assert_definite_not_own(scan(engine, data), "Target")
    data = stack({"X": sub("${P}-two")}, Target=resource("bucket", "beta-two"))
    assert_undetermined(scan(engine, data), "Target", held(GIVEN, STATES))


# -- Pseudo parameters of a known form -----------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "could", "cannot"),
    [
        (sub("${AWS::Region}-data"), "us-west-2-data", "billing-data"),
        (sub("${AWS::AccountId}-data"), "123456789012-data", "12345678901-data"),
        (sub("data.${AWS::URLSuffix}"), "data.amazonaws.com", "data.example.com"),
        (sub("${AWS::Partition}-data"), "aws-data", "awz-data"),
    ],
    ids=["region", "account", "url-suffix", "partition"],
)
def test_a_pseudo_parameter_of_a_known_form_is_what_it_can_be(
    engine: HybridEngine, value: Json, could: str, cannot: str
) -> None:
    pseudo = value["Fn::Sub"].split("${")[1].split("}")[0]
    why = f"which holds {pseudo}, set when the stack is deployed"
    report = scan(engine, stack({"X": value}, Target=resource("bucket", could)))
    assert_undetermined(report, "Target", held(why, STATES))
    assert_definite_not_own(
        scan(engine, stack({"X": value}, Target=resource("bucket", cannot))), "Target"
    )


def test_a_region_always_holds_a_hyphen_a_memory_s_name_never(engine: HybridEngine) -> None:
    """Through the kind's pattern: no memory's name, not even one AWS makes, is
    ``${AWS::Region}_notes``; one could be ``${AWS::StackName}_notes``."""
    known = stack({"X": sub("${AWS::Region}_notes")}, Target=resource("memory", None))
    assert_definite_not_own(scan(engine, known), "Target")
    unknown = stack({"X": sub("${AWS::StackName}_notes")}, Target=resource("memory", None))
    assert_undetermined(
        scan(engine, unknown),
        "Target",
        held(STACK_NAME, f"Target could have that value as its name, {NOT_SET}"),
    )


# -- What decides as it did ----------------------------------------------------------------------


def test_a_reference_settles_the_value(engine: HybridEngine) -> None:
    """``!GetAtt Notes.MemoryId`` is the id of Notes: its own, and the other memory is not."""
    data = stack(
        {"X": get_att("Notes", "MemoryId")},
        Notes=resource("memory", "notes"),
        Other=resource("memory", "other"),
    )
    report = scan(engine, data)
    assert {row.own for row in rows(report, "Notes")} == {True}
    assert_definite_not_own(report, "Other")


def test_a_resource_another_value_names_stays_the_agent_s_own(engine: HybridEngine) -> None:
    data = stack(
        {"A": "notes", "B": {"Ref": "P"}},
        Notes=resource("memory", "notes"),
        Other=resource("memory", "other"),
    )
    report = scan(engine, data)
    assert {(row.own, row.own_undetermined) for row in rows(report, "Notes")} == {(True, "")}
    assert_undetermined(
        report, "Other", held(GIVEN, "Other states a name that value could be", "Other", "B")
    )


def test_an_if_of_texts_alone_is_as_it_was(engine: HybridEngine) -> None:
    """Every option of the choice is text: none is a value the input does not state."""
    data = stack(
        {"X": {"Fn::If": ["Prod", "beta_two", "gamma"]}},
        Target=resource("bucket", "delta"),
    )
    data["Conditions"] = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    assert_definite_not_own(scan(engine, data), "Target")


def test_a_text_option_of_an_if_beside_an_unstated_one_is_compared(engine: HybridEngine) -> None:
    """The option ``beta_two`` is what the value is when the condition holds."""
    value = {"Fn::If": ["Prod", sub("${P}_three"), "beta_two"]}
    data = stack(
        {"X": value}, Target=resource("bucket", "beta_two"), Other=resource("bucket", "gamma")
    )
    data["Conditions"] = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    report = scan(engine, data)
    assert_undetermined(report, "Target", held(CHOSEN, STATES))
    assert_definite_not_own(report, "Other")


def test_two_variables_that_hold_the_same_value_are_both_named(engine: HybridEngine) -> None:
    data = stack({"A": {"Ref": "P"}, "B": {"Ref": "P"}}, Target=resource("bucket", "beta_two"))
    text = (
        f"The environment variables A and B of Agent hold a value {GIVEN}, and {STATES}, so "
        "whether Target is the agent's own cannot be told, and it is taken not to be."
    )
    assert_undetermined(scan(engine, data), "Target", text)


def test_a_literal_the_rule_of_a_lone_name_speaks_of_is_said_first(engine: HybridEngine) -> None:
    """A literal that no bucket states and a parameter: the sentence of ACCESS-15 stands,
    and the one of the parameter only says what nothing else does."""
    data = stack({"A": "alpha_one", "B": {"Ref": "P"}}, Target=resource("bucket", None))
    (sentence,) = {row.own_undetermined for row in rows(scan(engine, data), "Target")}
    assert sentence.startswith("The environment variable A of Agent holds a text that no ")


# -- A value a plan knows only after apply -------------------------------------------------------


def computed_variable(plan: Json, address: str, variable: str) -> None:
    """The environment variable ``variable`` of the runtime at ``address`` is known only
    after apply, and the plan records no expression for it."""
    for change in plan["resource_changes"]:
        if change["address"] == address:
            change["change"]["after"]["environment_variables"].pop(variable, None)
            change["change"]["after_unknown"].setdefault("environment_variables", {})[variable] = (
                True
            )


def test_a_value_known_only_after_apply_could_be_any_identifier() -> None:
    plan = plan_of()
    before = analyze(graph_of(plan))
    for target in (SUPPORT_MEMORY, SECRET, REPOSITORY):
        assert {row.own_undetermined for row in rows(before, target, BILLING)} == {""}
    computed_variable(plan, BILLING, "NOTES")
    report = analyze(graph_of(plan))
    why = f"which is not known ({COMPUTED})"
    for target in (SUPPORT_MEMORY, SECRET):
        text = (
            f"The environment variable NOTES of {BILLING} holds a value {why}, and {target} "
            f"states a name that value could be, so whether {target} is the agent's own "
            "cannot be told, and it is taken not to be."
        )
        found = rows(report, target, BILLING)
        assert {(row.own, row.certainty, row.own_undetermined) for row in found} == {
            (False, ReachCertainty.CONDITIONAL, text)
        }
    # The memory MEMORY_ID names stays the agent's own
    assert {row.own for row in rows(report, BILLING_MEMORY, BILLING)} == {True}


def test_a_map_of_variables_unknown_as_a_whole_is_as_it_was() -> None:
    """What a map the input does not state as a whole could hold is no value of a
    variable: the scope of a value is its own. This plan has no configuration, so the map
    is the provider's default and names nothing; one whose configuration sets it could
    hold any value (ACCESS-17, W-1: ``test_access_own_whole_map``)."""
    plan = plan_of()
    for change in plan["resource_changes"]:
        if change["address"] == BILLING:
            change["change"]["after"].pop("environment_variables", None)
            change["change"]["after_unknown"]["environment_variables"] = True
    for item in plan["planned_values"]["root_module"]["resources"]:
        if item["address"] == BILLING:
            item["values"].pop("environment_variables", None)
    report = analyze(graph_of(plan))
    for target in (BILLING_MEMORY, SECRET):
        found = rows(report, target, BILLING)
        assert {(row.own, row.own_undetermined) for row in found} == {(False, "")}


@pytest.mark.parametrize(
    ("reads", "unstated"),
    [
        ((), True),
        ((ir.NodeAttribute("aws_bedrockagentcore_memory.notes", "id"),), False),
        ((ir.AnyInstance("aws_bedrockagentcore_memory.notes"),), False),
        ((ir.Unfollowed(ir.UnknownReason.LOCAL_VALUE, "local.notes"),), True),
    ],
    ids=["nothing", "a-node", "any-instance", "not-followed"],
)
def test_a_plan_value_that_reads_a_node_is_settled_by_the_reference(
    reads: tuple[ir.Read, ...], unstated: bool
) -> None:
    part = ir.Unknown(ir.UnknownReason.EXPRESSION_NOT_IN_PLAN, reads=reads)
    assert access_adapters.unstated_part(part) is unstated


def test_every_reason_is_placed_once() -> None:
    """A reason added later must be put in one of the three sets by a decision."""
    sets = (
        access_adapters.UNSTATED_REASONS,
        access_adapters.UNREAD_REASONS,
        access_adapters.LEFT_REASONS,
    )
    assert sum(len(found) for found in sets) == len(ir.UnknownReason)
    assert frozenset().union(*sets) == frozenset(ir.UnknownReason)


@pytest.mark.parametrize(
    ("name", "unstated"),
    [("AWS::StackName", True), ("AWS::StackId", True), ("AWS::Region", False)],
)
def test_a_pseudo_parameter_without_a_known_form_could_be_anything(
    name: str, unstated: bool
) -> None:
    assert access_adapters.unstated_part(ir.PseudoParameter(name)) is unstated


# -- The container URI ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("uri", "why"),
    [
        ({"Ref": "P"}, GIVEN),
        (sub(PSEUDO_HOST + "/${P}:latest"), GIVEN),
        (sub("${P}/agents:latest"), GIVEN),
        ({"Fn::Join": ["", [URI, "/", {"Ref": "P"}, ":latest"]]}, GIVEN),
        ({"Fn::ImportValue": "Shared"}, IMPORTED),
        ({"Fn::If": ["Prod", {"Ref": "P"}, URI + "/cache:latest"]}, CHOSEN),
    ],
    ids=["parameter", "repository-part", "host", "join", "import", "if"],
)
def test_a_uri_the_input_does_not_state_could_pull_from_a_stated_repository(
    engine: HybridEngine, uri: Json, why: str
) -> None:
    data = with_uri(stack({}, Repo=repository("agents")), uri)
    data["Conditions"] = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    assert_undetermined(
        scan(engine, data), "Repo", pulled(why, "Repo states a name that value could be", "Repo")
    )


def test_a_stated_option_of_an_if_names_its_repository_under_the_condition(
    engine: HybridEngine,
) -> None:
    uri = {"Fn::If": ["Prod", sub(URI + "/agents/${P}:latest"), URI + "/cache:latest"]}
    data = with_uri(stack({}, Cache=repository("cache"), Other=repository("zeta")), uri)
    data["Conditions"] = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    report = scan(engine, data)
    assert_undetermined(
        report, "Cache", pulled(CHOSEN, "Cache states a name that value could be", "Cache")
    )
    assert_definite_not_own(report, "Other")


def test_the_repository_part_decides_which_repositories(engine: HybridEngine) -> None:
    """``agents/${P}`` could be ``agents/billing`` and never ``cache``."""
    data = with_uri(
        stack({}, Billing=repository("agents/billing"), Cache=repository("cache")),
        sub(URI + "/agents/${P}:latest"),
    )
    report = scan(engine, data)
    assert_undetermined(
        report, "Billing", pulled(GIVEN, "Billing states a name that value could be", "Billing")
    )
    assert_definite_not_own(report, "Cache")


def test_a_host_the_input_does_not_state_could_hold_a_slash(engine: HybridEngine) -> None:
    """The parameter before the first ``/`` could end in ``team``: the repository part
    could be ``team/agents`` as well as ``agents``."""
    data = with_uri(
        stack({}, Team=repository("team/agents"), Cache=repository("cache")),
        sub("${P}/agents:latest"),
    )
    report = scan(engine, data)
    assert_undetermined(
        report, "Team", pulled(GIVEN, "Team states a name that value could be", "Team")
    )
    assert_definite_not_own(report, "Cache")


@pytest.mark.parametrize(
    "uri",
    [sub(URI + "/agents:${P}"), sub(PSEUDO_HOST + "/agents@${P}")],
    ids=["tag", "digest"],
)
def test_a_stated_repository_part_still_names_its_repository(
    engine: HybridEngine, uri: Json
) -> None:
    """Only the tag or the digest is not stated: the URI names ``agents`` as a stated one
    does, and no other repository is in doubt."""
    data = with_uri(stack({}, Repo=repository("agents"), Cache=repository("cache")), uri)
    report = scan(engine, data)
    assert {(row.own, row.own_undetermined) for row in rows(report, "Repo")} == {(True, "")}
    assert_definite_not_own(report, "Cache")


def test_a_host_that_is_no_registry_of_ecr_names_no_repository(engine: HybridEngine) -> None:
    data = with_uri(stack({}, Repo=repository("agents")), sub("docker.io/${P}:latest"))
    assert_definite_not_own(scan(engine, data), "Repo")


def test_a_uri_bears_on_repositories_alone(engine: HybridEngine) -> None:
    data = with_uri(stack({}, Data=resource("bucket", "beta_two")), {"Ref": "P"})
    assert_definite_not_own(scan(engine, data), "Data")


def test_a_reference_in_the_uri_settles_it(engine: HybridEngine) -> None:
    """``${Repo.RepositoryUri}`` is the URI of Repo; only the tag is not stated."""
    data = with_uri(
        stack({}, Repo=repository("agents"), Cache=repository("cache")),
        sub("${Repo.RepositoryUri}:${P}"),
    )
    report = scan(engine, data)
    assert {row.own for row in rows(report, "Repo")} == {True}
    assert_definite_not_own(report, "Cache")


def test_a_reference_with_a_part_beside_it_settles_nothing(engine: HybridEngine) -> None:
    """``${Repo.RepositoryUri}-${P}`` is another repository than Repo, which could be any
    whose name holds a hyphen; Repo stays the agent's own by the reference."""
    uri = {"Fn::Join": ["", [get_att("Repo", "RepositoryUri"), "-", {"Ref": "P"}, ":latest"]]}
    data = with_uri(
        stack(
            {}, Repo=repository("agents"), Blue=repository("team-blue"), Cache=repository("cache")
        ),
        uri,
    )
    report = scan(engine, data)
    assert {row.own for row in rows(report, "Repo")} == {True}
    assert_undetermined(
        report, "Blue", pulled(GIVEN, "Blue states a name that value could be", "Blue")
    )
    assert_definite_not_own(report, "Cache")


def test_a_repository_a_grant_names_by_its_arn(engine: HybridEngine) -> None:
    """The CDK assets repository, outside the input, could be the one the image is in."""
    from tests.test_agentcore.test_access_findings import (
        PULL,
        TOKEN,
        allow,
        role,
        runtime,
        template,
    )

    assets = "arn:aws:ecr:us-east-1:123456789012:repository/cdk-assets"
    data = template(Role=role(allow(PULL, assets), TOKEN), Agent=runtime("Role"))
    data["Parameters"] = {"P": {"Type": "String"}}
    stated = scan(engine, copy.deepcopy(data))
    with_uri(data, {"Ref": "P"})
    report = scan(engine, data)
    (radius,) = report.agent_blast_radius
    (row,) = [row for row in radius.reach if row.capability == "image.pull"]
    (before,) = [
        row for row in stated.agent_blast_radius[0].reach if row.capability == "image.pull"
    ]
    # Conditional already: the grant writes out an account and a Region the input does
    # not settle; whose the repository is was not in doubt
    assert (before.own, before.certainty, before.own_undetermined) == (
        False,
        ReachCertainty.CONDITIONAL,
        "",
    )
    assert (row.own, row.certainty) == (False, ReachCertainty.CONDITIONAL)
    assert row.own_undetermined == pulled(
        GIVEN, f"{row.target} has a name that value could be", row.target
    )


def test_a_uri_known_only_after_apply_could_pull_from_any_repository() -> None:
    plan = plan_of()
    for change in plan["resource_changes"]:
        if change["address"] == BILLING:
            (artifact,) = change["change"]["after"]["agent_runtime_artifact"]
            (container,) = artifact["container_configuration"]
            container.pop("container_uri", None)
            unknown = change["change"]["after_unknown"]
            unknown["agent_runtime_artifact"] = [
                {"container_configuration": [{"container_uri": True}]}
            ]
    for item in plan["planned_values"]["root_module"]["resources"]:
        if item["address"] == BILLING:
            (artifact,) = item["values"]["agent_runtime_artifact"]
            (container,) = artifact["container_configuration"]
            container.pop("container_uri", None)
    report = analyze(graph_of(plan))
    text = (
        f"The container URI of {BILLING} names its repository by a value which is not known "
        f"({COMPUTED}), and {REPOSITORY} states a name that value could be, so whether "
        f"{REPOSITORY} is the agent's own cannot be told, and it is taken not to be."
    )
    found = rows(report, REPOSITORY, BILLING)
    assert {(row.own, row.certainty, row.own_undetermined) for row in found} == {
        (False, ReachCertainty.CONDITIONAL, text)
    }
    # An environment value is no URI: the memories keep what their values say
    assert {row.own_undetermined for row in rows(report, SUPPORT_MEMORY, BILLING)} == {""}


# -- The predicate, one node at a time -----------------------------------------------------------


def test_a_stated_arn_is_compared_as_text_whatever_the_form_of_names() -> None:
    """A memory's name holds no colon, its ARN does: a value that can only be an ARN is
    compared with the ARN the plan states; the repository part of a URI is a name, and
    is not."""
    graph = graph_of(plan_of())
    names = access.StatedNames(graph)
    arn = access_adapters.identifier_values_of(graph.nodes[SUPPORT_MEMORY])
    (stated,) = [value.text for canonical, value in arn if canonical == "arn" and value is not None]
    assert stated is not None
    head = stated.rsplit("/", 1)[0] + "/"
    value = UnstatedValue((PolicyValue((Known(head), Unresolved())),), "which is not known")
    assert not access_adapters.form_could_be_name("memory", value.forms[0], names.deployment)
    assert names.could_carry_unstated(SUPPORT_MEMORY, value) == (
        f"{SUPPORT_MEMORY} states an ARN that value could be"
    )
    assert names.could_carry_unstated(SUPPORT_MEMORY, value, names_only=True) is None


def test_an_unstated_record_is_held_by_one_thing() -> None:
    value = UnstatedValue((PolicyValue((Unresolved(),)),), "which is not known")
    with pytest.raises(ValueError, match="held by"):
        access.Unstated(value)
    with pytest.raises(ValueError, match="held by"):
        access.Unstated(value, variables=("X",), container_uri=True)
    with pytest.raises(ValueError, match="held by"):
        access.Unstated(value, environment=True, container_uri=True)
    with pytest.raises(ValueError, match="held by"):
        access.Unstated(value, variables=("X",), environment=True)
    assert access.Unstated(value, environment=True).environment
    with pytest.raises(ValueError, match="at least one form"):
        UnstatedValue((), "which is not known")


def test_the_value_itself_is_in_no_sentence(engine: HybridEngine) -> None:
    """What is known of a value is never written: ``${P}`` and the text beside it."""
    canary = "canary_7Hq2"
    data = stack({"X": sub("${P}" + canary)}, Target=resource("bucket", "beta_" + canary))
    report: ThreatReport = scan(engine, data)
    (sentence,) = {row.own_undetermined for row in rows(report, "Target")}
    assert sentence and canary not in sentence

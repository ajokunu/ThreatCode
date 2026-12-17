"""A choice at any level of an agent's configuration (ACCESS-19, review V7a).

ACCESS-18 (A-2) compared a choice option by option where it stood at a value: an
environment value or a container URI built by ``Fn::If``. Review V7a found what that left:

- M1: ``EnvironmentVariables: !If [C, {X: beta-two}, !Ref AWS::NoValue]``, a choice of whole
  maps, made a bucket named ``beta-two`` a definite path that is not the agent's own, even
  with ``{X: !Ref P}`` as an option, while the same choice of the URI's
  ``ContainerConfiguration`` was conditional. A choice the IR carries at any level of the
  environment is now compared option by option (``access_adapters.environment_options``,
  ``access.together``): a target that every option names is the agent's own, one that some
  option names is of undetermined owner, an option that sets no map names nothing, and an
  option the input does not state, or a value of an option, brings its own rule;
- M3: the rule that makes a repository outside the input the agent's own only where every
  option of the container URI pulls from it held without a test, so that dropping the count
  of the options made ``!If [C, <host>/ext-repo:latest, !Ref AWS::NoValue]`` take
  ``ext-repo`` as the agent's own and its path disappear;
- m2: folding the text options of a choice back into the forms of its unstated ones changed
  the sentence of a target that two such choices bear on;
- m3: the verb of a contested match of a URI that is a choice ("can pull from") held without
  a test.

Each case is read from CloudFormation JSON and from the same template in YAML with the
short-form intrinsics (``!If``, ``!Ref``, ``!Sub``), through the loader a scan uses. A
Terraform plan and a snapshot hold no choice: a plan holds the value the condition gave.
"""

from __future__ import annotations

from typing import Any

import pytest
import yaml

from tests.test_agentcore.test_access_findings import (
    PULL,
    TOKEN,
    allow,
    role,
    runtime,
    scan,
    template,
)
from tests.test_agentcore.test_access_own_unmatched import path_threats, resource, rows, stack
from tests.test_agentcore.test_access_own_unstated import given, with_uri
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import OwnNamedBy, OwnNamedByKind, OwnNamedWith, ThreatReport
from threatcode.models.threat import AssumptionKind, ReachCertainty
from threatcode.parsers._yaml import load_yaml_documents
from threatcode.parsers.loading import node_budget, to_plain_tree

Json = dict[str, Any]

HOST = "123456789012.dkr.ecr.us-east-1.amazonaws.com"
CONDITIONS = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
NO_VALUE = {"Ref": "AWS::NoValue"}
FORMS = ("json", "yaml")


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


# -- The YAML form ---------------------------------------------------------------------------


class _Tagged:
    """A value written with a short-form tag of CloudFormation's YAML."""

    def __init__(self, tag: str, value: object) -> None:
        self.tag = tag
        self.value = value


class _ShortFormDumper(yaml.SafeDumper):
    pass


def _represent(dumper: yaml.SafeDumper, tagged: _Tagged) -> yaml.Node:
    if isinstance(tagged.value, list):
        return dumper.represent_sequence(tagged.tag, tagged.value)
    if isinstance(tagged.value, dict):
        return dumper.represent_mapping(tagged.tag, tagged.value)
    return dumper.represent_scalar(tagged.tag, str(tagged.value))


_ShortFormDumper.add_representer(_Tagged, _represent)


def _short(value: object) -> object:
    """A template with each intrinsic function in its short form."""
    if isinstance(value, dict):
        if len(value) == 1:
            ((key, inner),) = value.items()
            if key == "Ref":
                return _Tagged("!Ref", inner)
            if key == "Fn::GetAtt" and isinstance(inner, list):
                return _Tagged("!GetAtt", ".".join(str(part) for part in inner))
            if key.startswith("Fn::"):
                return _Tagged(f"!{key[len('Fn::') :]}", _short(inner))
        return {key: _short(inner) for key, inner in value.items()}
    if isinstance(value, list):
        return [_short(item) for item in value]
    return value


def as_yaml(data: Json) -> str:
    """The template as CloudFormation YAML with the short-form intrinsics."""
    text = yaml.dump(_short(data), Dumper=_ShortFormDumper, sort_keys=False)
    assert any(f"!{name}" in text for name in ("If", "Ref", "Sub", "GetAtt", "Join")), text
    return text


def load_yaml(text: str) -> list[object]:
    """The documents of a YAML text as the scan's loader hands them to the parser."""
    budget = node_budget(len(text))
    return [to_plain_tree(document, max_nodes=budget) for document in load_yaml_documents(text)]


def read(engine: HybridEngine, data: Json, form: str) -> ThreatReport:
    """Scan ``data`` as JSON, or as the same template in YAML read by the scan's loader."""
    if form == "json":
        return scan(engine, data)
    (loaded,) = load_yaml(as_yaml(data))
    assert isinstance(loaded, dict)
    return scan(engine, loaded)


def test_the_yaml_form_is_the_same_template() -> None:
    data = conditioned(
        stack({"X": choice("a", NO_VALUE), "Y": {"Fn::Sub": "${P}-x"}}, R1=resource("bucket", "b"))
    )
    text = as_yaml(data)
    assert "X: !If" in text and "!Ref 'AWS::NoValue'" in text and "Y: !Sub" in text
    assert "RoleArn: !GetAtt 'Role.Arn'" in text
    assert load_yaml(text) == [data]


# -- Writing a choice ------------------------------------------------------------------------


def choice(first: object, second: object) -> Json:
    return {"Fn::If": ["Prod", first, second]}


def conditioned(data: Json) -> Json:
    data["Conditions"] = CONDITIONS
    return data


def pulled(target: str) -> str:
    return (
        f"The container URI of Agent pulls from {target} only under a condition, as it is one "
        "of several values, chosen when the input is deployed, and not every one of them names "
        f"{target}, so whether {target} is the agent's own cannot be told, and it is taken not "
        "to be."
    )


# -- M3: a repository outside the input that not every option pulls from ---------------------

EXTERNAL = "arn:aws:ecr:us-east-1:123456789012:repository/ext-repo"
TARGET = f"external:aws_ecr_repository:{EXTERNAL}"
# The options beside one that pulls from ext-repo, each of which names no repository of ECR:
# a case that leaves the URI not set, a parameter, and an image of another registry
OTHER_OPTIONS = {
    "no-value": NO_VALUE,
    "parameter": {"Ref": "P"},
    "public-registry": "public.ecr.aws/team/ext-repo:latest",
}


def external(uri: object, *, shared: bool) -> Json:
    """An agent whose role may pull from ext-repo, a repository outside the input, with the
    container URI ``uri``; with ``shared``, a second runtime on the same role that pulls an
    image of its own, so that what the agent can do to ext-repo is a finding."""
    data = conditioned(template(Role=role(allow(PULL, EXTERNAL), TOKEN), Agent=runtime("Role")))
    data["Parameters"] = {"P": {"Type": "String"}}
    with_uri(data, uri)
    if shared:
        second = runtime("Role")
        second["Properties"]["AgentRuntimeName"] = "second"
        second["Properties"]["AgentRuntimeArtifact"]["ContainerConfiguration"]["ContainerUri"] = (
            HOST + "/zzz:latest"
        )
        data["Resources"]["Second"] = second
    return data


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("other", sorted(OTHER_OPTIONS))
@pytest.mark.parametrize("first", [True, False], ids=["first", "second"])
def test_a_repository_outside_the_input_one_option_pulls_from_is_not_the_agent_s_own(
    engine: HybridEngine, form: str, other: str, first: bool
) -> None:
    """V7a's M3: one option pulls from ext-repo, and the other names no repository of ECR.
    The image comes from ext-repo only in one case, so whose ext-repo is cannot be told: the
    agent's row says so, and with a second agent on the role the agent's path to it is a
    finding, conditional and under that sentence."""
    options = (HOST + "/ext-repo:latest", OTHER_OPTIONS[other])
    uri = choice(*options) if first else choice(*reversed(options))
    (row,) = [
        row
        for row in rows(read(engine, external(uri, shared=False), form), TARGET)
        if row.capability == "image.pull"
    ]
    assert (row.own, row.certainty, row.own_undetermined) == (
        False,
        ReachCertainty.CONDITIONAL,
        pulled(TARGET),
    )
    report = read(engine, external(uri, shared=True), form)
    (threat,) = [t for t in path_threats(report, TARGET) if t.agent_path.capability == "image.pull"]
    assert threat.agent_path.certainty is ReachCertainty.CONDITIONAL and threat.confidence == 0.6
    assert "may not be its own" in threat.title
    (doubt,) = [
        a for a in threat.agent_path.hops[-1].assumptions if a.kind is AssumptionKind.NOT_OWN
    ]
    assert (doubt.subject, doubt.text) == (TARGET, pulled(TARGET))


@pytest.mark.parametrize("form", FORMS)
def test_a_repository_outside_the_input_every_option_pulls_from_is_the_agent_s_own(
    engine: HybridEngine, form: str
) -> None:
    """The control: two tags of ext-repo, and the agent pulls from it whichever is chosen."""
    uri = choice(HOST + "/ext-repo:latest", HOST + "/ext-repo:v2")
    report = read(engine, external(uri, shared=True), form)
    assert not path_threats(report, TARGET)
    assert {(row.own, row.own_undetermined) for row in rows(report, TARGET)} == {(True, "")}


# -- m2: the sentence of a target that two choices bear on -----------------------------------


@pytest.mark.parametrize("form", FORMS)
def test_two_choices_with_the_same_unstated_option_are_named_together(
    engine: HybridEngine, form: str
) -> None:
    """V7a's m2: ``X = If(C, alpha-one, !Ref P)`` and ``Z = If(C, gamma-one, !Ref P)``. The
    text options are compared as texts, and the two variables hold the one value the input
    does not state, which beta-two could be: one sentence names them together."""
    data = conditioned(
        stack(
            {"X": choice("alpha-one", {"Ref": "P"}), "Z": choice("gamma-one", {"Ref": "P"})},
            R1=resource("bucket", "beta-two"),
        )
    )
    text = (
        "The environment variables X and Z of Agent hold a value which is one of several, "
        "chosen when the input is deployed, and R1 states a name that value could be, so "
        "whether R1 is the agent's own cannot be told, and it is taken not to be."
    )
    report = read(engine, data, form)
    assert {(row.own, row.certainty, row.own_undetermined) for row in rows(report, "R1")} == {
        (False, ReachCertainty.CONDITIONAL, text)
    }


# -- m3: the verb of a contested match of a URI that is a choice -----------------------------


def repository(name: object) -> Json:
    return {"Type": "AWS::ECR::Repository", "Properties": {"RepositoryName": name}}


@pytest.mark.parametrize("form", FORMS)
def test_a_contested_match_of_a_uri_that_is_a_choice_says_it_can_pull_from(
    engine: HybridEngine, form: str
) -> None:
    """V7a's m3: an option pulls from R1, and R1b, whose name is a parameter, could have the
    same name. The URI is one of two, so the sentences say that it can pull from R1."""
    data = given(
        conditioned(
            with_uri(
                stack({}, R1=repository("agents"), R1b=repository({"Ref": "Q"})),
                choice(HOST + "/agents:latest", HOST + "/other:latest"),
            )
        ),
        "Q",
    )
    report = read(engine, data, form)
    for target in ("R1", "R1b"):
        text = (
            "The container URI of Agent can pull from R1, and R1b could have that text as its "
            "name, which is not known (a template parameter, set when the stack is deployed "
            f"(Q)), so whether {target} is the agent's own cannot be told, and it is taken not "
            "to be."
        )
        assert {(row.own, row.own_undetermined) for row in rows(report, target)} == {(False, text)}


# -- M1: a choice of whole maps of environment variables -------------------------------------


def chosen(target: str, variable: str = "X") -> str:
    return (
        f"The environment variable {variable} of Agent holds the name of {target} only under a "
        "condition, as it is one of several values, chosen when the input is deployed, and "
        f"not every one of them names {target}, so whether {target} is the agent's own cannot "
        "be told, and it is taken not to be."
    )


def with_map(variables: object, **resources: Json) -> Json:
    """An agent whose whole map of environment variables is ``variables``, beside
    ``resources``, under the conditions ``Prod`` and ``Other``."""
    data = conditioned(stack({}, **resources))
    data["Conditions"]["Other"] = {"Fn::Equals": [{"Ref": "AWS::Region"}, "eu-west-1"]}
    data["Resources"]["Agent"]["Properties"]["EnvironmentVariables"] = variables
    return data


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize(
    "other",
    [NO_VALUE, {"X": "other-one"}, {}],
    ids=["no-value", "another-text", "empty-map"],
)
@pytest.mark.parametrize("first", [True, False], ids=["first", "second"])
def test_a_target_one_map_names_is_of_undetermined_owner(
    engine: HybridEngine, form: str, other: object, first: bool
) -> None:
    """V7a's M1: one option of the map names the bucket, and the other sets no map, another
    text or no variable. The bucket is named under a condition only."""
    options = ({"X": "beta-two"}, other)
    data = with_map(choice(*options) if first else choice(*reversed(options)), R1=bucket())
    assert_undetermined_row(read(engine, data, form), "R1", chosen("R1"))


def bucket(name: object = "beta-two") -> Json:
    return resource("bucket", name)


def assert_undetermined_row(report: ThreatReport, target: str, text: str) -> None:
    """Every path to ``target`` is conditional under one ``not_own`` assumption of ``text``,
    and every row to it is conditional and not own, with that sentence."""
    for threat in path_threats(report, target):
        assert (
            threat.agent_path.certainty is ReachCertainty.CONDITIONAL and threat.confidence == 0.6
        )
        assert [
            a.text
            for a in threat.agent_path.hops[-1].assumptions
            if a.kind is AssumptionKind.NOT_OWN
        ] == [text]
    assert path_threats(report, target), target
    assert {(row.own, row.certainty, row.own_undetermined) for row in rows(report, target)} == {
        (False, ReachCertainty.CONDITIONAL, text)
    }


@pytest.mark.parametrize("form", FORMS)
def test_a_parameter_in_one_map_could_be_any_name(engine: HybridEngine, form: str) -> None:
    """V7a's M1 with ``{X: !Ref P}``: in that case X holds a value the input does not state,
    which the bucket's name could be."""
    data = with_map(choice({"X": {"Ref": "P"}}, NO_VALUE), R1=bucket())
    text = (
        "The environment variable X of Agent holds a value which is one of several, chosen when "
        "the input is deployed, and R1 states a name that value could be, so whether R1 is the "
        "agent's own cannot be told, and it is taken not to be."
    )
    assert_undetermined_row(read(engine, data, form), "R1", text)


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize(
    ("variables", "named"),
    [
        (choice({"X": "beta-two"}, {"X": "beta-two"}), ("X",)),
        (choice({"X": "beta-two"}, {"Y": "beta-two"}), ("X", "Y")),
        (
            choice({"X": choice("beta-two", "beta-two")}, {"Y": "beta-two", "Z": "gamma"}),
            ("X", "Y"),
        ),
        (
            {"Fn::If": ["Prod", choice({"X": "beta-two"}, {"X": "beta-two"}), {"X": "beta-two"}]},
            ("X",),
        ),
    ],
    ids=["same-variable", "another-variable", "a-choice-inside", "a-choice-of-choices"],
)
def test_a_target_every_map_names_is_the_agent_s_own(
    engine: HybridEngine, form: str, variables: Json, named: tuple[str, ...]
) -> None:
    """The maps are compared as wholes: a bucket that every option names, by whichever
    variable, is the agent's own, as one a stated value names is."""
    report = read(engine, with_map(variables, R1=bucket()), form)
    assert not path_threats(report, "R1")
    by = tuple(OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, v, OwnNamedWith.NAME) for v in named)
    assert {(row.own, row.own_named_by, row.own_undetermined) for row in rows(report, "R1")} == {
        (True, by, "")
    }


@pytest.mark.parametrize("form", FORMS)
def test_a_choice_inside_a_map_names_only_under_its_condition(
    engine: HybridEngine, form: str
) -> None:
    """``!If [C, {X: !If [D, beta-two, gamma]}, {X: beta-two}]``: in the first map the bucket
    is named only under D, so not in every case."""
    data = with_map(
        choice({"X": {"Fn::If": ["Other", "beta-two", "gamma"]}}, {"X": "beta-two"}), R1=bucket()
    )
    assert_undetermined_row(read(engine, data, form), "R1", chosen("R1"))


@pytest.mark.parametrize("form", FORMS)
def test_a_map_the_input_does_not_state_could_hold_any_value(
    engine: HybridEngine, form: str
) -> None:
    """An option that is no map the input states (an import, which a transform could make a
    map) could hold any value in that case: a bucket no option names is of undetermined
    owner too."""
    data = with_map(
        choice({"X": "beta-two"}, {"Fn::ImportValue": "Shared"}), R1=bucket(), R2=bucket("gamma")
    )
    report = read(engine, data, form)
    assert_undetermined_row(report, "R1", chosen("R1"))
    text = (
        "The environment variable X of Agent holds a value which is one of several, chosen when "
        "the input is deployed, and R2 states a name that value could be, and the value of any "
        "variable of its map of environment variables, which the input does not state either, "
        "could be an identifier of R2 as well, so whether R2 is the agent's own cannot be told, "
        "and it is taken not to be."
    )
    assert_undetermined_row(report, "R2", text)


@pytest.mark.parametrize("form", FORMS)
def test_the_rules_of_a_text_hold_for_a_text_of_a_map(engine: HybridEngine, form: str) -> None:
    """The controls: a text of one map leaves a bucket whose name AWS makes undetermined, as a
    text does (ACCESS-15, F2), in a sentence that says the variable can hold it; a memory,
    whose name pattern refuses a hyphen, could not be the text; and a Region code that no
    resource states adds no sentence."""
    data = with_map(
        choice({"X": "alpha-one"}, NO_VALUE), Open=bucket(None), Notes=resource("memory", None)
    )
    report = read(engine, data, form)
    text = (
        "The environment variable X of Agent can hold a text that no resource of the same kind "
        "as Open states as its name, id or ARN, and Open could have that text as its name, "
        "which the input does not set, so AWS makes one when it creates the resource, so "
        "whether Open is the agent's own cannot be told, and it is taken not to be."
    )
    assert_undetermined_row(report, "Open", text)
    assert {(row.own, row.certainty, row.own_undetermined) for row in rows(report, "Notes")} == {
        (False, ReachCertainty.DEFINITE, "")
    }
    region = read(engine, with_map(choice({"X": "us-east-1"}, NO_VALUE), Open=bucket(None)), form)
    assert {(row.own, row.certainty, row.own_undetermined) for row in rows(region, "Open")} == {
        (False, ReachCertainty.DEFINITE, "")
    }


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("level", ["uri", "container-configuration", "artifact"])
def test_a_choice_of_the_container_uri_at_any_level(
    engine: HybridEngine, form: str, level: str
) -> None:
    """The same rule for the URI, which the IR reads through a choice at any level above
    it: a repository one option pulls from is of undetermined owner."""
    agents, other = HOST + "/agents:latest", HOST + "/other:latest"
    data = conditioned(stack({}, Agents=repository("agents"), Other=repository("other")))
    artifact = data["Resources"]["Agent"]["Properties"]
    if level == "uri":
        artifact["AgentRuntimeArtifact"] = {
            "ContainerConfiguration": {"ContainerUri": choice(agents, other)}
        }
    elif level == "container-configuration":
        artifact["AgentRuntimeArtifact"] = {
            "ContainerConfiguration": choice({"ContainerUri": agents}, {"ContainerUri": other})
        }
    else:
        artifact["AgentRuntimeArtifact"] = choice(
            {"ContainerConfiguration": {"ContainerUri": agents}},
            {"ContainerConfiguration": {"ContainerUri": other}},
        )
    report = read(engine, data, form)
    assert_undetermined_row(report, "Agents", pulled("Agents"))
    assert_undetermined_row(report, "Other", pulled("Other"))

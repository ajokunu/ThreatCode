"""A choice of stated options compares each option (ACCESS-18, A-2).

A value built by ``Fn::If`` whose options are all stated named nothing: review V6's
``Fn::If`` of two literal container URIs, one of them the agent's own repository, gave a
definite image-pull path "which is not its own", and so did an environment value that is
one of two bucket names.

Each option is compared as a whole value is (``access_adapters.options_of``,
``access_adapters.configured_choices``, ``access_adapters.container_choice``,
``access.ownership``): a target that every option names is the agent's own, as a stated
match is; a target that some option names and not every one is of undetermined owner, with
a sentence that says it is named only under a condition (``access.chosen_assumption``); an
option that is itself unstated brings the rule of a value the input does not state for
that option (ACCESS-16, O-1), and an option that is text leaves of undetermined owner what
a text would (ACCESS-15, F2), in sentences that say the value can hold it. An option that
leaves the variable not set (``AWS::NoValue``) names nothing. Options are compared for each
value: two choices decided by one condition are not put together.

A Terraform plan and a snapshot hold no choice: a plan holds the value the condition gave.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import scan, sub
from tests.test_agentcore.test_access_own_unmatched import (
    NOT_SET,
    assert_definite_not_own,
    assert_undetermined,
    path_threats,
    resource,
    rows,
    stack,
)
from tests.test_agentcore.test_access_own_unstated import with_uri
from threatcode.agentcore import access_adapters
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir import resolved as ir
from threatcode.models.report import OwnNamedBy, OwnNamedByKind, OwnNamedWith, ThreatReport

Json = dict[str, Any]

HOST = "123456789012.dkr.ecr.us-east-1.amazonaws.com"
CONDITIONS = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def choice(*options: object) -> Json:
    """An ``Fn::If`` of two options, or nested ones for more."""
    if len(options) == 2:
        return {"Fn::If": ["Prod", options[0], options[1]]}
    return {"Fn::If": ["Prod", options[0], choice(*options[1:])]}


def chosen(target: str, variable: str = "X", holds: str = "name") -> str:
    return (
        f"The environment variable {variable} of Agent holds the {holds} of {target} only "
        "under a condition, as it is one of several values, chosen when the input is "
        f"deployed, and not every one of them names {target}, so whether {target} is the "
        "agent's own cannot be told, and it is taken not to be."
    )


def pulled(target: str) -> str:
    return (
        f"The container URI of Agent pulls from {target} only under a condition, as it is one "
        "of several values, chosen when the input is deployed, and not every one of them names "
        f"{target}, so whether {target} is the agent's own cannot be told, and it is taken not "
        "to be."
    )


def conditioned(data: Json) -> Json:
    data["Conditions"] = CONDITIONS
    return data


def assert_own(report: ThreatReport, target: str, named: tuple[OwnNamedBy, ...]) -> None:
    assert not path_threats(report, target)
    assert {(row.own, row.own_named_by, row.own_undetermined) for row in rows(report, target)} == {
        (True, named, "")
    }


def by(variable: str) -> tuple[OwnNamedBy, ...]:
    return (OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, variable, OwnNamedWith.NAME),)


URI = (OwnNamedBy(OwnNamedByKind.CONTAINER_URI),)


# -- An environment value --------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["bucket", "table", "secret", "memory"])
def test_a_target_one_option_names_is_of_undetermined_owner(
    engine: HybridEngine, kind: str
) -> None:
    """V6's form for an environment value: each option names its own target, and a third
    that no option names stays not the agent's own."""
    data = conditioned(
        stack(
            {"X": choice("alpha_one", "beta_two")},
            Alpha=resource(kind, "alpha_one"),
            Beta=resource(kind, "beta_two"),
            Gamma=resource(kind, "gamma_three"),
        )
    )
    report = scan(engine, data)
    assert_undetermined(report, "Alpha", chosen("Alpha"))
    assert_undetermined(report, "Beta", chosen("Beta"))
    assert_definite_not_own(report, "Gamma")


def test_a_target_every_option_names_is_the_agent_s_own(engine: HybridEngine) -> None:
    for value in (choice("alpha_one", "alpha_one"), choice("alpha_one", "alpha_one", "alpha_one")):
        data = conditioned(stack({"X": value}, Alpha=resource("bucket", "alpha_one")))
        assert_own(scan(engine, data), "Alpha", by("X"))


def test_an_option_that_sets_nothing_names_nothing(engine: HybridEngine) -> None:
    """``AWS::NoValue`` leaves the variable not set in that case."""
    data = conditioned(
        stack(
            {"X": choice("alpha_one", {"Ref": "AWS::NoValue"})},
            Alpha=resource("bucket", "alpha_one"),
        )
    )
    assert_undetermined(scan(engine, data), "Alpha", chosen("Alpha"))


def test_nested_choices_are_their_options(engine: HybridEngine) -> None:
    data = conditioned(
        stack(
            {"X": choice("alpha_one", "beta_two", "alpha_one")},
            Alpha=resource("bucket", "alpha_one"),
            Beta=resource("bucket", "beta_two"),
        )
    )
    report = scan(engine, data)
    assert_undetermined(report, "Alpha", chosen("Alpha"))
    assert_undetermined(report, "Beta", chosen("Beta"))
    value = ir.Choice((ir.Scalar((ir.Literal("a"),)), ir.Choice((None, ir.Scalar()))))
    assert access_adapters.options_of(value) == (ir.Scalar((ir.Literal("a"),)), None, ir.Scalar())


def test_a_target_another_value_names_stays_the_agent_s_own(engine: HybridEngine) -> None:
    data = conditioned(
        stack(
            {"X": choice("alpha_one", "beta_two"), "Y": "alpha_one"},
            Alpha=resource("bucket", "alpha_one"),
            Beta=resource("bucket", "beta_two"),
        )
    )
    report = scan(engine, data)
    assert_own(report, "Alpha", by("Y"))
    assert_undetermined(report, "Beta", chosen("Beta"))


def test_an_option_the_input_does_not_state_brings_its_own_rule(engine: HybridEngine) -> None:
    """``Fn::If`` of a text and a parameter: the text names its bucket under the condition,
    and the parameter could be any bucket's name, which the rule of ACCESS-16 says."""
    data = conditioned(
        stack(
            {"X": choice("alpha_one", sub("${P}-data"))},
            Alpha=resource("bucket", "alpha_one"),
            Logs=resource("bucket", "logs-data"),
            Gamma=resource("bucket", "gamma"),
        )
    )
    report = scan(engine, data)
    assert_undetermined(report, "Alpha", chosen("Alpha"))
    unstated = (
        "The environment variable X of Agent holds a value which is one of several, chosen "
        "when the input is deployed, and Logs states a name that value could be, so whether "
        "Logs is the agent's own cannot be told, and it is taken not to be."
    )
    assert_undetermined(report, "Logs", unstated)
    assert_definite_not_own(report, "Gamma")


def test_a_text_option_leaves_a_name_aws_makes_undetermined(engine: HybridEngine) -> None:
    """An option is a text like any other: where no bucket states it, a bucket whose name
    AWS makes could have it (ACCESS-15, F2), and the sentence says the value can hold it."""
    data = conditioned(stack({"X": choice("alpha_one", "beta_two")}, Open=resource("bucket", None)))
    text = (
        "The environment variable X of Agent can hold a text that no resource of the same "
        f"kind as Open states as its name, id or ARN, and Open could have that text as its "
        f"name, {NOT_SET}, so whether Open is the agent's own cannot be told, and it is taken "
        "not to be."
    )
    assert_undetermined(scan(engine, data), "Open", text)


def test_an_option_a_rival_could_carry_is_contested(engine: HybridEngine) -> None:
    """An option matches a bucket that a second bucket, whose name is a parameter, could
    be: neither is known to be the agent's, and the sentence says the value can hold it."""
    data = conditioned(
        stack(
            {"X": choice("alpha_one", "beta_two")},
            Alpha=resource("bucket", "alpha_one"),
            Other=resource("bucket", sub("${P}-x")),
            Open=resource("bucket", {"Ref": "P"}),
        )
    )
    (sentence,) = {row.own_undetermined for row in rows(scan(engine, data), "Alpha")}
    assert sentence.startswith("The environment variable X of Agent can hold the name of Alpha")


def test_an_option_that_is_a_region_code_names_nothing(engine: HybridEngine) -> None:
    """The Region rule holds for an option as for a text: ``us-east-1`` that no resource
    states adds no doubt, even beside a bucket whose name could be it, and the other
    option names its bucket under the condition."""
    data = conditioned(
        stack(
            {"X": choice("alpha-one", "us-east-1")},
            Alpha=resource("bucket", "alpha-one"),
            Open=resource("bucket", sub("${AWS::StackName}-1")),
        )
    )
    report = scan(engine, data)
    assert_undetermined(report, "Alpha", chosen("Alpha"))
    assert_definite_not_own(report, "Open")


def test_an_option_of_the_same_reference_names_the_resource(engine: HybridEngine) -> None:
    """An option that is the same parameter as the bucket's name names it as a whole value
    would (ACCESS-14); in both options, the bucket is the agent's own."""
    data = conditioned(
        stack({"X": choice({"Ref": "P"}, {"Ref": "P"})}, Data=resource("bucket", {"Ref": "P"}))
    )
    assert_own(scan(engine, data), "Data", by("X"))


# -- A container URI -------------------------------------------------------------------------


def repository(name: str) -> Json:
    return {"Type": "AWS::ECR::Repository", "Properties": {"RepositoryName": name}}


def test_a_repository_one_option_pulls_from_is_of_undetermined_owner(
    engine: HybridEngine,
) -> None:
    """V6's repro: ``Fn::If`` of two literal URIs, one of them the agent's own repository."""
    data = conditioned(
        with_uri(
            stack(
                {},
                Agents=repository("agents"),
                Other=repository("other"),
                Third=repository("third"),
            ),
            choice(HOST + "/agents:latest", HOST + "/other:latest"),
        )
    )
    report = scan(engine, data)
    assert_undetermined(report, "Agents", pulled("Agents"))
    assert_undetermined(report, "Other", pulled("Other"))
    assert_definite_not_own(report, "Third")


def test_a_repository_every_option_pulls_from_is_the_agent_s_own(engine: HybridEngine) -> None:
    """Two tags of one repository: the image is in that repository whichever is chosen."""
    data = conditioned(
        with_uri(
            stack({}, Agents=repository("agents"), Other=repository("other")),
            choice(HOST + "/agents:latest", HOST + "/agents:v2"),
        )
    )
    report = scan(engine, data)
    assert_own(report, "Agents", URI)
    assert_definite_not_own(report, "Other")


def test_an_option_of_the_uri_the_input_does_not_state(engine: HybridEngine) -> None:
    """A stated option and a parameter: the stated one pulls from its repository under the
    condition, and the parameter could be any repository's name."""
    data = conditioned(
        with_uri(
            stack({}, Agents=repository("agents"), Other=repository("other")),
            choice(HOST + "/agents:latest", {"Ref": "P"}),
        )
    )
    report = scan(engine, data)
    assert_undetermined(report, "Agents", pulled("Agents"))
    (sentence,) = {row.own_undetermined for row in rows(report, "Other")}
    assert sentence.startswith("The container URI of Agent names its repository by a value which")


def test_a_repository_outside_the_input_that_some_option_pulls_from(engine: HybridEngine) -> None:
    """The CDK assets repository, which a grant names by its ARN: one option pulls from it
    and one from another repository, so whose it is cannot be told; where both options
    pull from it, it is the agent's own, as for a stated URI."""
    from tests.test_agentcore.test_access_findings import (
        PULL,
        TOKEN,
        allow,
        role,
        runtime,
        template,
    )

    assets = "arn:aws:ecr:us-east-1:123456789012:repository/cdk-assets"

    def pulls(*uris: str) -> list[Any]:
        data = conditioned(template(Role=role(allow(PULL, assets), TOKEN), Agent=runtime("Role")))
        report = scan(engine, with_uri(data, choice(*uris)))
        (radius,) = report.agent_blast_radius
        return [row for row in radius.reach if row.capability == "image.pull"]

    (row,) = pulls(HOST + "/cdk-assets:a", HOST + "/other:b")
    assert (row.own, row.own_undetermined) == (False, pulled(row.target))
    assert {row.own for row in pulls(HOST + "/cdk-assets:a", HOST + "/cdk-assets:b")} == {True}

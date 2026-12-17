"""Three asymmetries of whose a target is (ACCESS-14, K-3).

- A value of an agent's environment that is the same unresolved reference as the name
  of a resource (the same template parameter, pseudo parameter or reference to an
  attribute, read from the normalized value and never from text) is the same text for
  certain, and names that resource under the usual rules: its own, unless another
  resource of the kind could carry the same text (``access_adapters.reference_form``,
  ``StatedNames.matched_with_form``). Two different parameters stay no match, and a
  Terraform plan, which records what an expression reads and not its text, proves no
  such sameness; a value the input does not state, which could be the name, leaves
  the resource of undetermined owner (ACCESS-16, test_access_own_unstated).
- Where a value of the agent matches one resource and a second could carry the same
  text, neither is known to be the agent's own: the second is conditional at most under
  ``not_own`` as well, with a sentence that names the value and the resource it matched
  (``access.Rivals``). A resource that no value matches, and whose name cannot be the
  text of one, is unchanged (one whose name could be is test_access_own_unmatched).
- The name of a secret is an identifier the analysis compares: an environment value
  equal to it names the secret, in a template, a plan and a snapshot alike.
- So is the name of a credential provider, the last part of its ARN, which the collector
  keeps an environment value equal to (``access_adapters.NAMED_ARN_PROPERTIES``,
  COLLECTOR-FIX-11, L-4).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_agentcore.scope_support import only_scope, scope_of
from tests.test_agentcore.test_access_findings import (
    PULL,
    STACK,
    TOKEN,
    allow,
    get_att,
    paths,
    repository,
    role,
    runtime,
    scan,
    sub,
    template,
)
from threatcode.agentcore import access, access_adapters
from threatcode.agentcore.access import FORM_RIVALS_COMPARED, StatedNames
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam.policy import PolicyValue
from threatcode.ir import resolved as ir
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import (
    AgentBlastRadius,
    EntryKind,
    OwnNamedWith,
    Reach,
    ThreatReport,
)
from threatcode.models.threat import ReachCertainty
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

Json = dict[str, Any]
READ = allow("bedrock-agentcore:GetEvent", sub(STACK + "memory/*"))
READ_SECRETS = allow("secretsmanager:GetSecretValue", "*")
PARAMETER = "a template parameter, set when the stack is deployed"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def memory(name: object) -> Json:
    return {
        "Type": "AWS::BedrockAgentCore::Memory",
        "Properties": {"Name": name, "EventExpiryDuration": 30},
    }


def stack(*statements: Json, environment: Json, **resources: Json) -> Json:
    """One agent with a role of its own that holds ``statements``, the environment it is
    given, the resources beside it, and the parameters ``P`` and ``Q``."""
    data = template(
        Role=role(*statements, TOKEN), Agent=runtime("Role", **environment), **resources
    )
    data["Parameters"] = {"P": {"Type": "String"}, "Q": {"Type": "String"}}
    return data


def rows(report: ThreatReport, target: str, agent: str = "Agent") -> list[Reach]:
    (radius,) = [entry for entry in report.agent_blast_radius if entry.agent == agent]
    assert isinstance(radius, AgentBlastRadius)
    found = [row for row in radius.reach if row.target == target]
    assert found, target
    return found


def own(report: ThreatReport, target: str, agent: str = "Agent") -> bool:
    owned = {row.own for row in rows(report, target, agent)}
    assert len(owned) == 1
    return owned.pop()


def undetermined(report: ThreatReport, target: str, agent: str = "Agent") -> str:
    """The sentence under which every row to ``target`` is conditional and not own."""
    found = rows(report, target, agent)
    assert {(row.own, row.certainty) for row in found} == {(False, ReachCertainty.CONDITIONAL)}
    sentences = {row.own_undetermined for row in found}
    assert len(sentences) == 1
    sentence = sentences.pop()
    assert sentence
    return sentence


def certainties(report: ThreatReport, target: str) -> set[str]:
    return {path[4] for path in paths(report) if path[1] == target}


# -- The same reference on both sides -----------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ({"Ref": "P"}, {"Ref": "P"}),
        (sub("${P}"), {"Ref": "P"}),
        (sub("${AWS::StackName}-notes"), sub("${AWS::StackName}-notes")),
        (sub("${AWS::StackName}-notes"), {"Fn::Join": ["", [{"Ref": "AWS::StackName"}, "-notes"]]}),
        (sub("notes-${P}-${AWS::Region}"), sub("notes-${P}-${AWS::Region}")),
        (get_att("Seed", "Value"), get_att("Seed", "Value")),
    ],
    ids=["parameter", "sub-of-a-parameter", "pseudo", "join-and-sub", "mixed", "attribute"],
)
def test_the_same_reference_names_the_memory(engine: HybridEngine, name: Any, value: Any) -> None:
    seed = {"Type": "AWS::SSM::Parameter", "Properties": {"Type": "String", "Value": "x"}}
    data = stack(READ, environment={"MEMORY_NAME": value}, Notes=memory(name), Seed=seed)
    report = scan(engine, data)

    assert certainties(report, "Notes") == set()
    assert own(report, "Notes") is True
    (named,) = {named for row in rows(report, "Notes") for named in row.own_named_by}
    assert (named.name, named.holds) == ("MEMORY_NAME", OwnNamedWith.NAME)


@pytest.mark.parametrize(
    ("name", "value", "certainty"),
    [
        # A value the input does not state, which could be the memory's name: whose the
        # memory is cannot be told (ACCESS-16, test_access_own_unstated)
        ({"Ref": "P"}, {"Ref": "Q"}, "conditional"),
        ("notes", {"Ref": "P"}, "conditional"),
        ({"Fn::ImportValue": "Shared"}, {"Fn::ImportValue": "Shared"}, "conditional"),
        (
            {"Fn::If": ["Prod", {"Ref": "P"}, "x"]},
            {"Fn::If": ["Prod", {"Ref": "P"}, "x"]},
            "conditional",
        ),
        # A text a name that is a parameter cannot be: a memory's name holds no hyphen.
        # One it could be leaves the memory of undetermined owner (ACCESS-15,
        # test_access_own_unmatched)
        ({"Ref": "P"}, "no-tes", "definite"),
        # The stack's name could be anything, and no memory's name holds a hyphen
        (sub("${AWS::StackName}-notes"), sub("${AWS::StackName}-other"), "definite"),
    ],
    ids=[
        "two-parameters",
        "text-and-parameter",
        "import",
        "if",
        "parameter-and-text",
        "other-text",
    ],
)
def test_what_is_not_the_same_reference_names_nothing(
    engine: HybridEngine, name: Any, value: Any, certainty: str
) -> None:
    data = stack(READ, environment={"MEMORY_NAME": value}, Notes=memory(name))
    data["Conditions"] = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    report = scan(engine, data)

    assert certainties(report, "Notes") == {certainty}
    assert own(report, "Notes") is False
    if certainty == "conditional":
        # An option of a choice that is text is compared as a text is (ACCESS-18, A-2):
        # the memory's name, one option of which is ``x``, could be it
        said = (
            "can hold a text that no resource of the same kind as Notes states"
            if "Fn::If" in value
            else "holds a value which "
        )
        assert undetermined(report, "Notes").startswith(
            f"The environment variable MEMORY_NAME of Agent {said}"
        )


def test_a_second_memory_that_could_carry_the_text_leaves_both_undetermined(
    engine: HybridEngine,
) -> None:
    data = stack(
        READ,
        environment={"MEMORY_NAME": {"Ref": "P"}},
        Notes=memory({"Ref": "P"}),
        Spare=memory("spare"),
    )
    report = scan(engine, data)

    assert certainties(report, "Notes") == certainties(report, "Spare") == {"conditional"}
    assert undetermined(report, "Notes") == (
        "The environment variable MEMORY_NAME of Agent holds the name of Notes, and Spare "
        "states a name that text could be, because the input does not state that text, so "
        "whether Notes is the agent's own cannot be told, and it is taken not to be."
    )
    assert undetermined(report, "Spare") == (
        "The environment variable MEMORY_NAME of Agent holds the name of Notes, and Spare "
        "states a name that text could be, because the input does not state that text, so "
        "whether Spare is the agent's own cannot be told, and it is taken not to be."
    )


def test_two_memories_of_the_same_reference_are_neither_named(engine: HybridEngine) -> None:
    data = stack(
        READ,
        environment={"MEMORY_NAME": {"Ref": "P"}},
        Notes=memory({"Ref": "P"}),
        Twin=memory({"Ref": "P"}),
    )
    report = scan(engine, data)

    assert "Twin has the same name as it" in undetermined(report, "Notes")
    assert "Notes has the same name as it" in undetermined(report, "Twin")


def test_a_memory_the_known_text_rules_out_is_no_rival(engine: HybridEngine) -> None:
    data = stack(
        READ,
        environment={"MEMORY_NAME": sub("${AWS::StackName}-notes")},
        Notes=memory(sub("${AWS::StackName}-notes")),
        Other=memory(sub("${AWS::StackName}-other")),
        Plain=memory("plain_other"),
    )
    report = scan(engine, data)

    assert own(report, "Notes") is True
    assert certainties(report, "Other") == certainties(report, "Plain") == {"definite"}


@pytest.mark.parametrize(
    "rival",
    [{"Ref": "Q"}, "prod-notes", sub("${Q}-notes"), None],
    ids=["parameter", "text-with-the-same-end", "same-end-after-a-parameter", "no-name"],
)
def test_a_memory_that_could_end_as_the_value_does_is_a_rival(
    engine: HybridEngine, rival: Any
) -> None:
    other: Json = memory(rival)
    if rival is None:
        del other["Properties"]["Name"]
    data = stack(
        READ,
        environment={"MEMORY_NAME": sub("${AWS::StackName}-notes")},
        Notes=memory(sub("${AWS::StackName}-notes")),
        Other=other,
    )
    report = scan(engine, data)

    assert certainties(report, "Notes") == certainties(report, "Other") == {"conditional"}
    assert "holds the name of Notes, and Other" in undetermined(report, "Other")


def test_past_the_number_compared_a_rival_is_taken_to_be_there() -> None:
    """Memories whose names all end as the value does and that the known text still rules
    out: at most ``FORM_RIVALS_COMPARED`` of them are compared, and past that one of the
    others is taken to be a rival, never no rival."""
    for count, owned in ((20, True), (FORM_RIVALS_COMPARED + 40, False)):
        resources: dict[str, Json] = {
            f"Notes{index:04d}": memory(sub(f"${{AWS::StackName}}-{index:04d}-notes"))
            for index in range(count)
        }
        name = sub("${AWS::StackName}-0000-notes")
        data = template(
            Role=role(READ, TOKEN), Agent=runtime("Role", MEMORY_NAME=name), **resources
        )
        graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data))
        found = access.ownership(access.EntryPoint("Agent", EntryKind.RUNTIME), only_scope(graph))
        assert ("Notes0000" in found.nodes) is owned, count
        if not owned:
            assert (
                f"the input holds more resources of the same kind than the {FORM_RIVALS_COMPARED} "
                "that are compared with a value it does not state, and one of the others may "
                "have that text as its name"
            ) in found.undetermined["Notes0000"].text


def test_a_plan_whose_values_read_the_same_attribute_proves_nothing() -> None:
    """A plan records what an expression refers to, not its text: the memory's name and the
    agent's value both read ``random_pet.p.id`` and may still be different text."""
    plan = json.loads(
        (Path(__file__).parents[1] / "fixtures/agentcore/own_by_name/plan.json").read_text(
            encoding="utf-8"
        )
    )
    runtime_address = "aws_bedrockagentcore_agent_runtime.concierge"
    memory_address = "aws_bedrockagentcore_memory.concierge"
    references = {"references": ["random_pet.p.id", "random_pet.p"]}
    for resource in plan["configuration"]["root_module"]["resources"]:
        if resource["address"] == memory_address:
            resource["expressions"]["name"] = references
        if resource["address"] == runtime_address:
            resource["expressions"]["environment_variables"] = references
    for change in plan["resource_changes"]:
        if change["address"] == memory_address:
            change["change"]["after"].pop("name")
            change["change"]["after_unknown"]["name"] = True
        if change["address"] == runtime_address:
            change["change"]["after"]["environment_variables"] = {}
            change["change"]["after_unknown"]["environment_variables"] = {"MEMORY_NAME": True}
    for resource in plan["planned_values"]["root_module"]["resources"]:
        if resource["address"] == memory_address:
            resource["values"].pop("name")
        if resource["address"] == runtime_address:
            resource["values"]["environment_variables"] = {}
    graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(plan))
    node = only_scope(graph).nodes[runtime_address]

    assert access_adapters.configured_forms(node, only_scope(graph)) == {}
    assert (
        access_adapters.reference_form(
            only_scope(graph).nodes[memory_address].attribute("name"), only_scope(graph)
        )
        is None
    )
    report = HybridEngine().analyze(graph, input_file="plan.json")
    assert own(report, memory_address, runtime_address) is False


def test_values_not_collected_never_have_a_form() -> None:
    """Two values a snapshot does not hold are never the same text, however they read."""
    graph = scope_of([])
    withheld = ir.Scalar(
        (ir.Unknown(ir.UnknownReason.NOT_COLLECTED, "withheld", (), ir.Occurrence("a", 0)),)
    )
    whole = ir.Scalar((ir.Unknown(ir.UnknownReason.NOT_COLLECTED, "withheld"),))
    for value in (withheld, whole):
        assert access_adapters.reference_form(value, only_scope(graph)) is None
    parameter = ir.Scalar((ir.Unknown(ir.UnknownReason.PARAMETER, "P"),))
    assert access_adapters.reference_form(parameter, only_scope(graph)) is not None
    assert access_adapters.reference_form(ir.Scalar((ir.Literal("text"),)), graph) is None
    # A reference to a node the graph does not hold is no text that can be compared
    missing = ir.Scalar((ir.NodeAttribute("Missing", "Arn"),))
    assert access_adapters.reference_form(missing, only_scope(graph)) is None


# -- A rival of a match is of undetermined owner too ---------------------------------------------


def test_a_rival_whose_name_is_a_parameter_is_conditional(engine: HybridEngine) -> None:
    data = stack(
        READ,
        environment={"MEMORY_NAME": "notes"},
        Notes=memory("notes"),
        Other=memory({"Ref": "Q"}),
    )
    report = scan(engine, data)

    assert certainties(report, "Notes") == certainties(report, "Other") == {"conditional"}
    assert undetermined(report, "Other") == (
        "The environment variable MEMORY_NAME of Agent holds the name of Notes, and Other "
        f"could have that text as its name, which is not known ({PARAMETER} (Q)), so whether "
        "Other is the agent's own cannot be told, and it is taken not to be."
    )
    titles = {threat.title for threat in report.threats if threat.agent_path is not None}
    assert all("may not be its own" in title for title in titles if "Other" in title)


def test_a_rival_without_a_name_is_conditional(engine: HybridEngine) -> None:
    unnamed = {"Type": "AWS::BedrockAgentCore::Memory", "Properties": {"EventExpiryDuration": 30}}
    data = stack(READ, environment={"MEMORY_NAME": "notes"}, Notes=memory("notes"), Other=unnamed)
    report = scan(engine, data)

    assert "Other could have that text as its name, which the input does not set" in (
        undetermined(report, "Other")
    )


def test_a_resource_no_value_matches_is_unchanged(engine: HybridEngine) -> None:
    """No memory states the value, and none can have it as its name (a memory's name holds
    no hyphen): both are not the agent's own for certain. A value that the parameter
    could be leaves ``Other`` of undetermined owner (ACCESS-15, test_access_own_unmatched)."""
    data = stack(
        READ,
        environment={"MEMORY_NAME": "else-where"},
        Notes=memory("notes"),
        Other=memory({"Ref": "Q"}),
    )
    report = scan(engine, data)

    assert certainties(report, "Notes") == certainties(report, "Other") == {"definite"}
    assert own(report, "Other") is False
    assert {row.own_undetermined for row in rows(report, "Other")} == {""}


def test_a_rival_another_value_names_or_the_agent_refers_to_stays_its_own(
    engine: HybridEngine,
) -> None:
    data = stack(
        READ,
        environment={"MEMORY_NAME": "notes", "OTHER": get_att("Other", "MemoryId")},
        Notes=memory("notes"),
        Other=memory({"Ref": "Q"}),
    )
    report = scan(engine, data)

    assert own(report, "Other") is True
    assert certainties(report, "Other") == set()
    assert certainties(report, "Notes") == {"conditional"}


def test_a_rival_repository_of_the_image_is_conditional(engine: HybridEngine) -> None:
    resources = {
        "Images": repository("agents"),
        "Other": {"Type": "AWS::ECR::Repository", "Properties": {"RepositoryName": {"Ref": "Q"}}},
    }
    data = stack(allow(PULL, "*"), environment={}, **resources)
    report = scan(engine, data)

    assert undetermined(report, "Other") == (
        "The container URI of Agent pulls from Images, and Other could have that text as its "
        f"name, which is not known ({PARAMETER} (Q)), so whether Other is the agent's own cannot "
        "be told, and it is taken not to be."
    )


def test_a_rival_in_a_plan_is_conditional() -> None:
    """The plan of the snapshot case shared_wildcard_role, the billing agent naming its
    memory by name, and the support memory's name known only after apply."""
    from tests.test_agentcore.test_access_own_undetermined import (
        BILLING,
        BILLING_MEMORY,
        SUPPORT_MEMORY,
        analyze,
        computed_name,
        graph_of,
        plan_of,
    )

    plan = plan_of("billing_memory")
    before = analyze(graph_of(plan))
    assert {row.certainty for row in rows(before, SUPPORT_MEMORY, BILLING)} == {
        ReachCertainty.DEFINITE
    }
    computed_name(plan, SUPPORT_MEMORY)
    report = analyze(graph_of(plan))

    sentence = undetermined(report, SUPPORT_MEMORY, BILLING)
    assert sentence.startswith(
        f"The environment variable MEMORY_ID of {BILLING} holds the name of {BILLING_MEMORY}, "
        f"and {SUPPORT_MEMORY} could have that text as its name, which is not known"
    )
    for threat in report.threats:
        if threat.agent_path is not None and (
            threat.agent_path.entry,
            threat.agent_path.target,
        ) == (
            BILLING,
            SUPPORT_MEMORY,
        ):
            assert threat.agent_path.certainty is ReachCertainty.CONDITIONAL


def _snapshot_scan(tmp_path: Path, data: Json) -> Json:
    path = tmp_path / f"snapshot-{len(list(tmp_path.iterdir()))}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "--format", "json"])
    report: Json = json.loads(result.stdout)
    # 2 (1.0.0's, the branch's 3) for a scan left incomplete, else 1 on its findings
    assert result.exit_code == (2 if report["coverage"]["errors"] else 1), result.output
    return report


def _snapshot_rows(report: Json, agent: str, target: str) -> list[Json]:
    (radius,) = (r for r in report["agent_blast_radius"] if r["agent"] == agent)
    found = [row for row in radius["reach"] if row["target"] == target]
    assert found, target
    return found


def _shared_wildcard_role(billing_memory: str) -> Json:
    from tests.test_collector import snapshot_cases as cases
    from threatcode.agentcore.collector.snapshot import dump_snapshot

    data: Json = json.loads(dump_snapshot(cases.shared_wildcard_role(billing_memory).snapshot()))
    return data


def test_a_rival_in_a_snapshot_is_conditional(tmp_path: Path) -> None:
    """The billing agent names its memory by name; the name of the support memory was
    withheld, so it could be that name."""
    from tests.test_agentcore.test_access_own_undetermined import (
        BILLING,
        BILLING_MEMORY,
        SUPPORT_MEMORY,
    )

    data = _shared_wildcard_role("billing_memory")
    complete = _snapshot_scan(tmp_path, copy.deepcopy(data))
    assert {row["certainty"] for row in _snapshot_rows(complete, BILLING, SUPPORT_MEMORY)} == {
        "definite"
    }
    (call,) = (
        call
        for call in data["calls"]
        if call["operation"] == "GetMemory"
        and call["parameters"]["memoryId"] == "support_memory-GhIjKl5678"
    )
    (page,) = call["result"]["pages"]
    del page["data"]["memory"]["name"]
    page["withheld"] = ["memory.name"]
    report = _snapshot_scan(tmp_path, data)

    for target in (BILLING_MEMORY, SUPPORT_MEMORY):
        found = _snapshot_rows(report, BILLING, target)
        assert {(row["own"], row["certainty"]) for row in found} == {(False, "conditional")}
    (sentence,) = {
        row["own_undetermined"] for row in _snapshot_rows(report, BILLING, SUPPORT_MEMORY)
    }
    assert sentence.startswith(
        f"The environment variable MEMORY_ID of {BILLING} holds the name of {BILLING_MEMORY}, "
        f"and {SUPPORT_MEMORY} could have that text as its name"
    )


# -- The name of a secret -----------------------------------------------------------------------


def secret(name: object = "service/credentials") -> Json:
    properties = {} if name is None else {"Name": name}
    return {"Type": "AWS::SecretsManager::Secret", "Properties": properties}


def test_the_name_of_a_secret_names_it_in_a_template(engine: HybridEngine) -> None:
    data = stack(READ_SECRETS, environment={"SECRET_NAME": "service/credentials"}, Vault=secret())
    report = scan(engine, data)

    assert own(report, "Vault") is True
    (named,) = {named for row in rows(report, "Vault") for named in row.own_named_by}
    assert (named.name, named.holds) == ("SECRET_NAME", OwnNamedWith.NAME)


def test_a_secret_without_a_name_rivals_the_match(engine: HybridEngine) -> None:
    data = stack(
        READ_SECRETS,
        environment={"SECRET_NAME": "service/credentials"},
        Vault=secret(),
        Spare=secret(None),
    )
    report = scan(engine, data)

    assert "Spare could have that text as its name" in undetermined(report, "Vault")
    assert "holds the name of Vault, and Spare could have that text" in (
        undetermined(report, "Spare")
    )


def test_the_name_of_a_secret_names_it_in_a_plan() -> None:
    from tests.test_agentcore.test_access_own_undetermined import BILLING, SECRET, plan_of

    plan = plan_of()
    for change in plan["resource_changes"]:
        if change["address"] == BILLING:
            change["change"]["after"]["environment_variables"]["WAREHOUSE"] = (
                "analytics/warehouse-credentials"
            )
    for resource in plan["planned_values"]["root_module"]["resources"]:
        if resource["address"] == BILLING:
            resource["values"]["environment_variables"]["WAREHOUSE"] = (
                "analytics/warehouse-credentials"
            )
    graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(plan))
    names = StatedNames(only_scope(graph))

    assert names.named_with("analytics/warehouse-credentials") == ((SECRET, OwnNamedWith.NAME),)
    report = HybridEngine().analyze(graph, input_file="plan.json")
    assert own(report, SECRET, BILLING) is True


def test_the_name_of_a_secret_names_it_in_a_snapshot(tmp_path: Path) -> None:
    from tests.test_agentcore.test_access_own_undetermined import BILLING, SECRET

    data = _shared_wildcard_role("billing_memory-AbCdEf1234")
    complete = _snapshot_scan(tmp_path, copy.deepcopy(data))
    assert {row["own"] for row in _snapshot_rows(complete, BILLING, SECRET)} == {False}
    (call,) = (
        call
        for call in data["calls"]
        if call["operation"] == "GetAgentRuntime" and "billing" in json.dumps(call["parameters"])
    )
    (page,) = call["result"]["pages"]
    page["data"]["environmentVariables"]["WAREHOUSE"] = "analytics/warehouse-credentials"
    report = _snapshot_scan(tmp_path, data)

    found = _snapshot_rows(report, BILLING, SECRET)
    assert {row["own"] for row in found} == {True}
    assert {json.dumps(row["own_named_by"]) for row in found} == {
        json.dumps([{"by": "environment_variable", "name": "WAREHOUSE"}])
    }


def test_a_secret_name_is_a_name_the_analysis_reads() -> None:
    data = template(Vault=secret())
    graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data))
    node = only_scope(graph).nodes["Vault"]

    assert access_adapters.stated_name_of(node, only_scope(graph)) == "service/credentials"
    # The vendored schema gives a secret's Name no pattern: any text may be one
    assert access_adapters.name_pattern("aws_secretsmanager_secret") is None


# -- The name of a credential provider ----------------------------------------------------------

READ_TOKENS = allow("bedrock-agentcore:GetResourceOauth2Token", "*")


def provider(name: object = "github") -> Json:
    return {
        "Type": "AWS::BedrockAgentCore::OAuth2CredentialProvider",
        "Properties": {"Name": name, "CredentialProviderVendor": "GithubOauth2"},
    }


def test_the_name_of_a_credential_provider_names_it_in_a_template(engine: HybridEngine) -> None:
    data = stack(READ_TOKENS, environment={"PROVIDER": "github"}, Vault=provider())
    report = scan(engine, data)

    assert own(report, "Vault") is True
    (named,) = {named for row in rows(report, "Vault") for named in row.own_named_by}
    assert (named.name, named.holds) == ("PROVIDER", OwnNamedWith.NAME)
    other = stack(READ_TOKENS, environment={"PROVIDER": "slack"}, Vault=provider())
    assert own(scan(engine, other), "Vault") is False


def test_a_credential_provider_named_by_a_parameter_rivals_the_match(engine: HybridEngine) -> None:
    data = stack(
        READ_TOKENS,
        environment={"PROVIDER": "github"},
        Vault=provider(),
        Spare=provider({"Ref": "P"}),
    )
    report = scan(engine, data)

    assert "Spare could have that text as its name" in undetermined(report, "Vault")


def test_the_name_of_a_credential_provider_names_it_in_a_snapshot(tmp_path: Path) -> None:
    from dataclasses import replace

    from tests.test_collector import snapshot_cases as cases
    from threatcode.agentcore.collector.snapshot import dump_snapshot

    grant = cases.document(
        {"Effect": "Allow", "Action": "bedrock-agentcore:GetResourceOauth2Token", "Resource": "*"}
    )

    def collected(value: str) -> Json:
        recorder = cases.Recorder()
        cases.record_iam(recorder, [cases.Role("ledger-agent-runtime", inline=[("vault", grant)])])
        cases.record_runtimes(recorder, [replace(cases.LEDGER, environment={"PROVIDER": value})])
        recorder.ok(
            cases.AC,
            "ListOauth2CredentialProviders",
            {
                "credentialProviders": [
                    {
                        "name": name,
                        "credentialProviderVendor": "GithubOauth2",
                        "credentialProviderArn": (
                            f"{cases.AGENTCORE}token-vault/default/oauth2credentialprovider/{name}"
                        ),
                        "createdTime": cases.CREATED,
                        "lastUpdatedTime": cases.CREATED,
                    }
                    for name in ("github", "slack")
                ]
            },
        )
        data: Json = json.loads(dump_snapshot(cases.complete(recorder).snapshot()))
        return data

    agent = "aws_bedrockagentcore_agent_runtime.ledger_agent"
    github = "aws_bedrockagentcore_oauth2_credential_provider.github"
    slack = "aws_bedrockagentcore_oauth2_credential_provider.slack"
    data = collected("github")
    (call,) = (call for call in data["calls"] if call["operation"] == "GetAgentRuntime")
    assert call["result"]["pages"][0]["data"]["environmentVariables"] == {"PROVIDER": "github"}
    report = _snapshot_scan(tmp_path, data)
    found = _snapshot_rows(report, agent, github)
    assert {row["own"] for row in found} == {True}
    assert {json.dumps(row["own_named_by"]) for row in found} == {
        json.dumps([{"by": "environment_variable", "name": "PROVIDER"}])
    }
    assert {row["own"] for row in _snapshot_rows(report, agent, slack)} == {False}
    unnamed = _snapshot_scan(tmp_path, collected("nothing"))
    assert {row["own"] for row in _snapshot_rows(unnamed, agent, github)} == {False}


def _arn_format(kind: str) -> str | None:
    """The vendored ARN format of an AgentCore kind; None for a kind without an ARN."""
    from threatcode.iam import identity

    found = {
        access_adapters.arn_format_of(row.iam_resource)
        for row in identity.IDENTITIES
        if row.terraform == f"aws_bedrockagentcore_{kind}" and row.iam_resource
    }
    assert len(found) <= 1, kind
    return found.pop() if found else None


def test_the_rows_of_credential_providers_are_those_of_the_vendored_data() -> None:
    """Each kind of the table is one whose vendored ARN ends in ``${Name}``, as it stands,
    and whose vendored schema states that name in ``Name``, of the pattern ``name_pattern``
    reads; and every AgentCore kind whose names the collector compares an environment
    value with (``access.NAMED_BY_A_COLLECTED_VALUE``) and whose ARN ends so is in it."""
    from threatcode.agentcore import model, snapshots

    for kind, (template_name, plan_name) in access_adapters.NAMED_ARN_PROPERTIES.items():
        arn = _arn_format(kind)
        assert arn is not None and arn.endswith("/${Name}"), kind
        cloudformation = model.resource_type(model.Kind(kind)).cloudformation
        info = snapshots.property_info(cloudformation, template_name)
        assert info is not None and info.pattern, kind
        assert access_adapters.name_pattern(kind) == info.pattern
        assert plan_name == "name"
    agentcore = {kind.value for kind in model.Kind} & access.NAMED_BY_A_COLLECTED_VALUE
    ending = {kind for kind in agentcore if (_arn_format(kind) or "").endswith("/${Name}")}
    assert ending == set(access_adapters.NAMED_ARN_PROPERTIES)


# -- The cost of a value whose text is not stated -----------------------------------------------


@pytest.mark.parametrize("named", ["suffixed", "parameter"])
def test_matching_by_a_reference_costs_the_same_for_each_agent(
    monkeypatch: pytest.MonkeyPatch, named: str
) -> None:
    """Agents that each name their memory by a reference compare it with a bounded number
    of other memories, however many there are: those that could end as the value does."""
    counted = [0]
    compare = access._texts_may_be_equal

    def counting(first: PolicyValue, second: PolicyValue) -> bool:
        counted[0] += 1
        return compare(first, second)

    monkeypatch.setattr(access, "_texts_may_be_equal", counting)
    for count in (20, 300):
        counted[0] = 0
        resources: dict[str, Json] = {}
        parameters: Json = {}
        for index in range(count):
            if named == "suffixed":
                name: Any = sub(f"${{AWS::StackName}}-notes-a{index:04d}")
            else:
                parameters[f"P{index}"] = {"Type": "String"}
                name = {"Ref": f"P{index}"}
            resources[f"Notes{index:04d}"] = memory(name)
            resources[f"Role{index:04d}"] = role(
                allow("bedrock-agentcore:GetEvent", get_att(f"Notes{index:04d}", "MemoryArn")),
                TOKEN,
            )
            resources[f"Agent{index:04d}"] = runtime(f"Role{index:04d}", MEMORY_NAME=name)
        data = template(**resources)
        data["Parameters"] = parameters
        graph = only_scope(InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data)))
        names = StatedNames(graph)
        owned = [
            access.ownership(
                access.EntryPoint(f"Agent{index:04d}", EntryKind.RUNTIME), graph, names
            )
            for index in range(count)
        ]
        assert counted[0] <= 2 * count, (named, count, counted[0])
        if named == "suffixed":
            assert all(f"Notes{index:04d}" in found.nodes for index, found in enumerate(owned))
        else:
            # Any parameter could be any other: every memory is of undetermined owner
            assert all(
                f"Notes{index:04d}" in found.undetermined for index, found in enumerate(owned)
            )
    assert FORM_RIVALS_COMPARED >= 2

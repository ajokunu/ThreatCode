"""A match that a rival blocks: whose the target is cannot be told (ACCESS-13, D-1 and D-2).

A whole value of an agent's environment names a node when it equals the node's name, id
or ARN and no other node of the kind could carry the same text
(``access.StatedNames.matched_with``). Where one could (another node states the same
text, or its name is not known, is computed or is a parameter), the value names nothing,
and before this the target was simply not the agent's own: its paths were reported at
the certainty of the grant, with the words "which is not its own".

Now such a target is of undetermined owner (``access.Ownership.undetermined``): what the
agent can do to it is reported as to a target that is not its own, never dropped, at
conditional certainty at most, under an assumption of its own kind
(``AssumptionKind.NOT_OWN``) that says what names the target and which other resource
could carry the same text and why. The reach row is conditional as well, and a finding
says "which may not be its own". What goes on from such a target (a code interpreter
whose role the agent gains) does not rest on whose it is, and keeps its certainty.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_agentcore.scope_support import only_scope
from threatcode.agentcore.access import Ownership, StatedNames
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import OwnNamedWith, ThreatReport
from threatcode.models.threat import AssumptionKind, PathAssumption, ReachCertainty
from threatcode.parsers import detect_and_parse
from threatcode.parsers.terraform_plan import TerraformPlanParser

Json = dict[str, Any]

BILLING = "aws_bedrockagentcore_agent_runtime.billing_agent"
BILLING_MEMORY = "aws_bedrockagentcore_memory.billing_memory_AbCdEf1234"
SUPPORT_MEMORY = "aws_bedrockagentcore_memory.support_memory_GhIjKl5678"
BILLING_MEMORY_ID = "billing_memory-AbCdEf1234"
COPY = "aws_bedrockagentcore_memory.copy"
INTERPRETER = "aws_bedrockagentcore_code_interpreter.reports_interpreter"
INTERPRETER_ID = "reports_interpreter-Mn0pQr7St8"
OTHER_INTERPRETER = "aws_bedrockagentcore_code_interpreter.other"
OTHER_INTERPRETER_ID = "other_interpreter-Zz0pQr7St8"
SECRET = "aws_secretsmanager_secret.analytics_warehouse_credentials"
REPOSITORY = "aws_ecr_repository.agents_billing"
ROLE = "aws_iam_role.agents_shared_runtime"

# -- Inputs -------------------------------------------------------------------------------------


def plan_of(memory_id: str = BILLING_MEMORY_ID) -> Json:
    """The plan the snapshot case ``shared_wildcard_role`` converts to, with what the
    billing agent's ``MEMORY_ID`` holds.

    The values the collector withheld (``API_TOKEN``) are left out of the environment of
    each runtime. Read as a plan, and not as a snapshot, such a value is one known only
    after apply with no reference, which could be the name of any resource and leaves
    every target of the agent of undetermined owner (ACCESS-16,
    ``test_access_own_unstated``); the tests here are about a match and its rivals.
    """
    from tests.test_collector import snapshot_cases as cases
    from threatcode.agentcore.collector.convert import convert

    plan: Json = copy.deepcopy(
        convert(cases.shared_wildcard_role(billing_memory=memory_id).snapshot()).plan
    )
    for change in plan["resource_changes"]:
        marks = change["change"]["after_unknown"].get("environment_variables")
        if isinstance(marks, dict):
            marks.pop("API_TOKEN", None)
    return plan


def _each(plan: Json, address: str) -> list[tuple[Json, Json, list[Json]]]:
    """The change and the planned resource at ``address``: each with its values and the
    list it is in."""
    found = []
    for listed, values in (
        (plan["resource_changes"], lambda item: item["change"]["after"]),
        (plan["planned_values"]["root_module"]["resources"], lambda item: item["values"]),
    ):
        (item,) = (item for item in listed if item["address"] == address)
        found.append((item, values(item), listed))
    return found


def twin(plan: Json, address: str, new: str, edit: Callable[[Json], None]) -> None:
    """Add a copy of the node at ``address`` at ``new``, its values changed by ``edit``."""
    for item, _, listed in _each(plan, address):
        copied = copy.deepcopy(item)
        copied["address"], copied["name"] = new, new.split(".", 1)[1]
        values = copied["change"]["after"] if "change" in copied else copied["values"]
        edit(values)
        listed.append(copied)


def computed_name(plan: Json, address: str) -> None:
    """The name of the node at ``address`` is known only after apply."""
    for item, values, _ in _each(plan, address):
        values.pop("name", None)
        if "change" in item:
            item["change"]["after_unknown"]["name"] = True


def other_interpreter(values: Json) -> None:
    """A second code interpreter, with no execution role: the only way to the secret is
    through the first."""
    values["code_interpreter_id"] = OTHER_INTERPRETER_ID
    values["code_interpreter_arn"] = values["code_interpreter_arn"].replace(
        INTERPRETER_ID, OTHER_INTERPRETER_ID
    )
    values["name"] = "other_interpreter"
    values.pop("execution_role_arn", None)


def allow(plan: Json, action: str) -> None:
    """The shared role allows ``action`` on every resource as well."""
    for _, values, _ in _each(plan, ROLE):
        (inline,) = values["inline_policy"]
        document = json.loads(inline["policy"])
        document["Statement"].append({"Effect": "Allow", "Action": action, "Resource": "*"})
        inline["policy"] = json.dumps(document)


def graph_of(plan: Json) -> InfraGraph:
    return InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(plan))


def analyze(graph: InfraGraph) -> ThreatReport:
    return HybridEngine().analyze(graph, input_file="input")


# -- What a report says -------------------------------------------------------------------------


def paths_to(report: ThreatReport, target: str, agent: str = BILLING) -> dict[str, Any]:
    """The path threats of ``agent`` that end in ``target``, by capability."""
    return {
        threat.agent_path.capability: threat
        for threat in report.threats
        if threat.agent_path is not None
        and threat.agent_path.entry == agent
        and threat.agent_path.target == target
    }


def rows_to(report: ThreatReport, target: str, agent: str = BILLING) -> dict[str, Any]:
    (radius,) = (radius for radius in report.agent_blast_radius if radius.agent == agent)
    return {row.capability: row for row in radius.reach if row.target == target}


def doubts(threat: Any) -> list[PathAssumption]:
    """The assumptions of the kind ``NOT_OWN`` anywhere on a path."""
    return [
        assumption
        for hop in threat.agent_path.hops
        for assumption in hop.assumptions
        if assumption.kind is AssumptionKind.NOT_OWN
    ]


def assert_undetermined(report: ThreatReport, target: str, sentence: str) -> None:
    """Each path to ``target`` is reported, conditional, under one assumption whose text
    is ``sentence``, in a finding that says the target may not be the agent's own; and
    each reach row of it is conditional and not own."""
    found = paths_to(report, target)
    assert found, target
    for capability, threat in found.items():
        assert threat.agent_path.certainty is ReachCertainty.CONDITIONAL, capability
        (doubt,) = doubts(threat)
        assert doubt.subject == target
        assert doubt.text == sentence
        assert doubt in threat.agent_path.hops[-1].assumptions
        assert "may not be its own" in threat.title
        assert f"on {target}, which may not be its own." in threat.description
        assert "is not its own" not in threat.title + threat.description
        assert sentence in threat.description
    rows = rows_to(report, target)
    assert set(found) <= set(rows)
    for row in rows.values():
        assert row.own is False
        assert row.certainty is ReachCertainty.CONDITIONAL
        assert row.own_named_by == ()


# -- A memory: the paths that are findings ------------------------------------------------------

COMPUTED = (
    "known only after apply, and the plan records no expression for it: the provider "
    "computes it, or a dynamic block sets it"
)


def test_a_match_by_name_beside_a_memory_whose_name_is_computed_is_conditional() -> None:
    plan = plan_of("billing_memory")
    complete = analyze(graph_of(plan))
    for threat in paths_to(complete, BILLING_MEMORY).values():
        raise AssertionError(f"the billing memory is the billing agent's own: {threat.title}")
    computed_name(plan, SUPPORT_MEMORY)
    report = analyze(graph_of(plan))
    assert_undetermined(
        report,
        BILLING_MEMORY,
        f"The environment variable MEMORY_ID of {BILLING} holds the name of {BILLING_MEMORY}, "
        f"and {SUPPORT_MEMORY} could have that text as its name, which is not known "
        f"({COMPUTED}), so whether {BILLING_MEMORY} is the agent's own cannot be told, and "
        "it is taken not to be.",
    )
    assert set(paths_to(report, BILLING_MEMORY)) == {"memory.read", "memory.write"}


def test_a_second_memory_that_states_the_same_id_leaves_both_undetermined() -> None:
    plan = plan_of()
    twin(plan, BILLING_MEMORY, COPY, lambda values: None)
    report = analyze(graph_of(plan))
    for target, other in ((BILLING_MEMORY, COPY), (COPY, BILLING_MEMORY)):
        assert_undetermined(
            report,
            target,
            f"The environment variable MEMORY_ID of {BILLING} holds the id of {target}, and "
            f"{other} states the same text as its id, so whether {target} is the agent's "
            "own cannot be told, and it is taken not to be.",
        )
    # The support agent's memory, which nothing rivals, is untouched
    support = paths_to(report, SUPPORT_MEMORY)
    assert {threat.agent_path.certainty for threat in support.values()} == {ReachCertainty.DEFINITE}
    assert not [
        doubt
        for threat in report.threats
        if threat.agent_path
        for doubt in doubts(threat)
        if doubt.subject == SUPPORT_MEMORY
    ]


def test_a_memory_whose_name_cannot_be_the_id_of_a_contested_match_is_no_rival() -> None:
    """Two memories state the id the billing agent holds; a third memory whose name is
    computed cannot be named so, since a memory's name holds no hyphen
    (``StatedNames.could_carry`` for a match by id): what the agent can do to it is
    definite, with no assumption."""
    third = "aws_bedrockagentcore_memory.third"

    def other_memory(values: Json) -> None:
        values["id"] = "third_memory-Zz9Yy8Xx7W"
        values["arn"] = values["arn"].replace("support_memory-GhIjKl5678", values["id"])

    plan = plan_of()
    twin(plan, BILLING_MEMORY, COPY, lambda values: None)
    twin(plan, SUPPORT_MEMORY, third, other_memory)
    computed_name(plan, third)
    report = analyze(graph_of(plan))
    found = paths_to(report, third)
    assert found
    assert {threat.agent_path.certainty for threat in found.values()} == {ReachCertainty.DEFINITE}
    assert not [doubt for threat in found.values() for doubt in doubts(threat)]
    assert {row.own_undetermined for row in rows_to(report, third).values()} == {""}
    # The two that state it are both undetermined
    assert {threat.agent_path.certainty for threat in paths_to(report, COPY).values()} == {
        ReachCertainty.CONDITIONAL
    }


def test_a_match_nobody_rivals_is_the_agent_s_own_with_no_assumption() -> None:
    report = analyze(graph_of(plan_of()))
    assert paths_to(report, BILLING_MEMORY) == {}
    rows = rows_to(report, BILLING_MEMORY)
    assert rows and all(row.own for row in rows.values())
    assert all(
        row.certainty is ReachCertainty.DEFINITE and row.threat_id == "" for row in rows.values()
    )
    assert not [doubt for threat in report.threats if threat.agent_path for doubt in doubts(threat)]
    names = StatedNames(only_scope(graph_of(plan_of())))
    assert names.matched_with(BILLING_MEMORY_ID) == ((BILLING_MEMORY, OwnNamedWith.ID, None),)


def test_a_capability_about_others_applies_to_an_undetermined_target_under_the_assumption() -> None:
    """``control.tamper`` is about a target that is not the agent's own: on a memory
    whose owner cannot be told it holds, conditional, under the assumption; on the
    agent's own memory it does not hold at all."""
    plan = plan_of()
    allow(plan, "bedrock-agentcore:DeleteMemory")
    own = analyze(graph_of(plan))
    assert "control.tamper" not in rows_to(own, BILLING_MEMORY)
    assert "control.tamper" in rows_to(own, SUPPORT_MEMORY)
    twin(plan, BILLING_MEMORY, COPY, lambda values: None)
    report = analyze(graph_of(plan))
    tamper = rows_to(report, BILLING_MEMORY)["control.tamper"]
    assert tamper.certainty is ReachCertainty.CONDITIONAL and not tamper.own
    assert "control.self_modify" not in rows_to(report, BILLING_MEMORY)


# -- A code interpreter, whose kind has no vendored name pattern --------------------------------


def test_an_id_match_beside_an_interpreter_whose_name_is_not_known_is_conditional() -> None:
    """No pattern is vendored for a code interpreter's name, so another interpreter whose
    name is not known could be named as the id. The row of the interpreter is
    conditional and not own; the path that goes on through it to the secret its role
    reads does not rest on whose the interpreter is, and stays definite: the second
    interpreter has no execution role, so that path runs through the first."""
    plan = plan_of(INTERPRETER_ID)
    alone = analyze(graph_of(plan))
    (invoke,) = rows_to(alone, INTERPRETER).values()
    assert invoke.own and invoke.certainty is ReachCertainty.DEFINITE
    twin(plan, INTERPRETER, OTHER_INTERPRETER, other_interpreter)
    computed_name(plan, OTHER_INTERPRETER)
    report = analyze(graph_of(plan))
    (invoke,) = rows_to(report, INTERPRETER).values()
    assert invoke.capability == "interpreter.invoke"
    assert invoke.certainty is ReachCertainty.CONDITIONAL and not invoke.own
    assert "interpreter.invoke" not in rows_to(report, OTHER_INTERPRETER)
    names = StatedNames(only_scope(graph_of(plan)))
    ((address, what, rival),) = names.matched_with(INTERPRETER_ID)
    assert (address, what) == (INTERPRETER, OwnNamedWith.ID)
    assert rival == (
        f"{OTHER_INTERPRETER} could have that text as its name, which is not known ({COMPUTED})"
    )
    # Through the interpreter, the secret is read for certain
    (read,) = paths_to(report, SECRET).values()
    assert [hop.destination for hop in read.agent_path.hops] == [INTERPRETER, SECRET]
    assert read.agent_path.certainty is ReachCertainty.DEFINITE
    assert not doubts(read)
    assert [hop.certainty for hop in read.agent_path.hops] == [ReachCertainty.DEFINITE] * 2
    assert rows_to(report, SECRET)["secrets.read"].certainty is ReachCertainty.DEFINITE


def test_an_ownership_never_holds_an_own_node_as_undetermined() -> None:
    doubt = PathAssumption(AssumptionKind.NOT_OWN, "a", "t")
    with pytest.raises(ValueError, match="undetermined"):
        Ownership(frozenset({"a"}), undetermined={"a": doubt})


def test_a_value_that_names_a_node_wins_over_one_that_a_rival_blocks() -> None:
    """The billing agent holds the memory's id, which names it, and its name, which a
    memory whose name is computed rivals: the memory is its own, with no assumption."""
    plan = plan_of()
    for item, values, _ in _each(plan, BILLING):
        variables = values["environment_variables"]
        variables["MEMORY_NAME"] = "billing_memory"
    computed_name(plan, SUPPORT_MEMORY)
    report = analyze(graph_of(plan))
    assert paths_to(report, BILLING_MEMORY) == {}
    rows = rows_to(report, BILLING_MEMORY)
    assert {"memory.read", "memory.write"} <= set(rows)
    assert all(row.own for row in rows.values())
    assert not [gap for gap in report.not_evaluable if gap.address == BILLING]


def test_two_repositories_of_one_name_leave_the_image_s_repository_undetermined() -> None:
    plan = plan_of()
    twin(plan, REPOSITORY, "aws_ecr_repository.copy", lambda values: None)
    report = analyze(graph_of(plan))
    (pull,) = paths_to(report, REPOSITORY).values()
    assert pull.agent_path.capability == "image.pull"
    (doubt,) = doubts(pull)
    assert doubt.text == (
        f"The container URI of {BILLING} pulls from {REPOSITORY}, and "
        "aws_ecr_repository.copy has the same name, so whether "
        f"{REPOSITORY} is the agent's own cannot be told, and it is taken not to be."
    )
    assert pull.agent_path.certainty is ReachCertainty.CONDITIONAL


# -- A template whose second interpreter's name is a parameter ----------------------------------

TEMPLATE: Json = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"OtherName": {"Type": "String"}},
    "Resources": {
        "Secret": {
            "Type": "AWS::SecretsManager::Secret",
            "Properties": {"Name": "analytics/warehouse"},
        },
        "InterpreterRole": {
            "Type": "AWS::IAM::Role",
            "Properties": {
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "Policies": [
                    {
                        "PolicyName": "read",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": "secretsmanager:GetSecretValue",
                                    "Resource": {"Ref": "Secret"},
                                }
                            ],
                        },
                    }
                ],
            },
        },
        "WarehouseInterpreter": {
            "Type": "AWS::BedrockAgentCore::CodeInterpreterCustom",
            "Properties": {
                "Name": "warehouse_interpreter",
                "ExecutionRoleArn": {"Fn::GetAtt": ["InterpreterRole", "Arn"]},
                "NetworkConfiguration": {"NetworkMode": "SANDBOX"},
            },
        },
        "OtherInterpreter": {
            "Type": "AWS::BedrockAgentCore::CodeInterpreterCustom",
            "Properties": {
                "Name": {"Ref": "OtherName"},
                "ExecutionRoleArn": {"Fn::GetAtt": ["InterpreterRole", "Arn"]},
                "NetworkConfiguration": {"NetworkMode": "SANDBOX"},
            },
        },
        "AnalystRole": {
            "Type": "AWS::IAM::Role",
            "Properties": {
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "Policies": [
                    {
                        "PolicyName": "interpreters",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": [
                                        "bedrock-agentcore:StartCodeInterpreterSession",
                                        "bedrock-agentcore:InvokeCodeInterpreter",
                                    ],
                                    "Resource": "*",
                                }
                            ],
                        },
                    }
                ],
            },
        },
        "AnalystRuntime": {
            "Type": "AWS::BedrockAgentCore::Runtime",
            "Properties": {
                "AgentRuntimeName": "analyst_agent",
                "RoleArn": {"Fn::GetAtt": ["AnalystRole", "Arn"]},
                "AgentRuntimeArtifact": {
                    "ContainerConfiguration": {
                        "ContainerUri": (
                            "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/analyst:latest"
                        )
                    }
                },
                "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
                "EnvironmentVariables": {"INTERPRETER_NAME": "warehouse_interpreter"},
            },
        },
    },
}


def _template(tmp_path: Path, other_name: Any) -> Path:
    template = copy.deepcopy(TEMPLATE)
    template["Resources"]["OtherInterpreter"]["Properties"]["Name"] = other_name
    path = tmp_path / f"template-{len(list(tmp_path.iterdir()))}.json"
    path.write_text(json.dumps(template), encoding="utf-8")
    return path


def test_a_match_by_name_beside_an_interpreter_named_by_a_parameter_is_conditional(
    tmp_path: Path,
) -> None:
    named = analyze(InfraGraph.from_parsed(detect_and_parse(_template(tmp_path, "scratch"))))
    rows = rows_to(named, "WarehouseInterpreter", "AnalystRuntime")
    assert rows["interpreter.invoke"].own is True
    report = analyze(
        InfraGraph.from_parsed(detect_and_parse(_template(tmp_path, {"Ref": "OtherName"})))
    )
    row = rows_to(report, "WarehouseInterpreter", "AnalystRuntime")["interpreter.invoke"]
    assert row.own is False and row.certainty is ReachCertainty.CONDITIONAL
    # The rival is not known to be another's either (ACCESS-14, K-3): it is conditional,
    # under an assumption that names the value and the interpreter it matched
    other = rows_to(report, "OtherInterpreter", "AnalystRuntime")["interpreter.invoke"]
    assert other.own is False and other.certainty is ReachCertainty.CONDITIONAL
    assert other.own_undetermined == (
        "The environment variable INTERPRETER_NAME of AnalystRuntime holds the name of "
        "WarehouseInterpreter, and OtherInterpreter could have that text as its name, which "
        "is not known (a template parameter, set when the stack is deployed (OtherName)), so "
        "whether OtherInterpreter is the agent's own cannot be told, and it is taken not to be."
    )
    graph = InfraGraph.from_parsed(detect_and_parse(_template(tmp_path, {"Ref": "OtherName"})))
    ((address, what, rival),) = StatedNames(only_scope(graph)).matched_with("warehouse_interpreter")
    assert (address, what) == ("WarehouseInterpreter", OwnNamedWith.NAME)
    assert rival == (
        "OtherInterpreter could have that text as its name, which is not known (a template "
        "parameter, set when the stack is deployed (OtherName))"
    )


# -- Every output format ------------------------------------------------------------------------


@pytest.fixture
def undetermined_plan(tmp_path: Path) -> Path:
    plan = plan_of()
    twin(plan, BILLING_MEMORY, COPY, lambda values: None)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return path


SENTENCE = (
    f"The environment variable MEMORY_ID of {BILLING} holds the id of {BILLING_MEMORY}, and "
    f"{COPY} states the same text as its id, so whether {BILLING_MEMORY} is the agent's own "
    "cannot be told, and it is taken not to be."
)


def _run(path: Path, *options: str) -> tuple[str, str]:
    """The report the scan writes, and what it says besides."""
    result = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", *options])
    assert result.exit_code == 1, result.output
    return result.stdout, result.stderr


def test_the_json_states_the_assumption_and_a_conditional_row(undetermined_plan: Path) -> None:
    report = json.loads(_run(undetermined_plan, "--format", "json")[0])
    (threat,) = (
        threat
        for threat in report["threats"]
        if threat.get("agent_path")
        and threat["agent_path"]["entry"] == BILLING
        and threat["agent_path"]["target"] == BILLING_MEMORY
        and threat["agent_path"]["capability"] == "memory.read"
    )
    assert threat["agent_path"]["certainty"] == "conditional"
    assert {"kind": "not_own", "subject": BILLING_MEMORY, "text": SENTENCE} in threat["agent_path"][
        "hops"
    ][-1]["assumptions"]
    assert threat["title"] == "Agent reaches a resource that may not be its own (memory.read)"
    (radius,) = (r for r in report["agent_blast_radius"] if r["agent"] == BILLING)
    (row,) = (
        row
        for row in radius["reach"]
        if row["target"] == BILLING_MEMORY and row["capability"] == "memory.read"
    )
    assert row["certainty"] == "conditional" and row["own"] is False
    assert row["threat_id"] == threat["id"]


def test_the_markdown_and_sarif_state_the_assumption(undetermined_plan: Path) -> None:
    markdown, _ = _run(undetermined_plan, "--format", "markdown")
    assert SENTENCE.replace("_", "\\_") in markdown or SENTENCE in markdown
    assert "may not be its own" in markdown
    sarif = json.loads(_run(undetermined_plan, "--format", "sarif")[0])
    # A conditional hop states what it assumes in its step of the code flow (port step 11)
    texts = [
        step["location"]["message"]["text"]
        for run in sarif["runs"]
        for result in run["results"]
        if BILLING_MEMORY in json.dumps(result)
        for flow in result.get("codeFlows", [])
        for thread in flow["threadFlows"]
        for step in thread["locations"]
    ]
    assert any(SENTENCE in text for text in texts), texts


def test_the_summary_line_does_not_count_such_a_path_as_definite(
    undetermined_plan: Path, tmp_path: Path
) -> None:
    complete = tmp_path / "complete.json"
    complete.write_text(json.dumps(plan_of()), encoding="utf-8")
    before = "".join(_run(complete, "--format", "json", "-o", str(tmp_path / "a.json")))
    after = "".join(_run(undetermined_plan, "--format", "json", "-o", str(tmp_path / "b.json")))
    line = next(line for line in before.splitlines() if "agent path" in line)
    assert "10 agent paths (10 definite)" in line, line
    # Six paths more: the support agent's two to the copy, which is not its own, definite,
    # and the billing agent's four to the two memories that state its id, conditional
    line = next(line for line in after.splitlines() if "agent path" in line)
    assert "16 agent paths (12 definite)" in line, line


def test_the_rival_of_a_value_is_the_node_whose_name_could_be_it() -> None:
    from threatcode.agentcore.access import OpenNames
    from threatcode.iam.policy import Known, PolicyValue, Unresolved

    names = OpenNames()
    names.add(PolicyValue((Known("report"), Unresolved(ref="P"))), "a")
    names.add(PolicyValue((Known("other"), Unresolved(ref="Q"))), "b")
    assert names.rival("report_x") == "a"
    assert names.rival("report_x", "a") is None
    assert names.rival("other_x", "a") == "b"
    names.add_anything("c")
    assert names.rival("anything", "a") == "c"
    assert names.rival("anything", "c") is None
    names.add_anything()
    assert names.rival("anything", "c") == ""

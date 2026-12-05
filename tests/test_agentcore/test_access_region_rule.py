"""A stated equality outranks the Region rule (ACCESS-17, R1 of review V6).

ACCESS-16 took a value of an agent that is, as a whole, a Region code of the partition,
``${AWS::Region}`` or ``${AWS::AccountId}``, to be a Region or an account that names no
resource, so that it would add no worthless doubt (a bucket whose name AWS makes "could
have that text as its name"). It applied the rule where a value is matched as well: a
bucket named ``us-east-1`` beside an agent whose ``BUCKET`` holds ``us-east-1`` became a
definite path "which is not its own" at confidence 1.0, in a template, a plan and a
snapshot alike, and a bucket whose name is ``${AWS::AccountId}`` was no longer named by
the same pseudo parameter, although the input states the equality. Both were the agent's
own before ACCESS-16.

The rule only removes doubt; it never removes a match (``access_adapters.taken_to_be_a_region``,
``access_adapters.unstated_value``). A value that equals what a resource states, as text
or as the same pseudo parameter, names that resource as before ACCESS-16, whatever its
form; only where no resource states it is it taken to name nothing, so that it adds no
doubt. Where a resource does state it, the value is compared as any other, and leaves of
undetermined owner what any value would (a table whose name AWS makes, beside a bucket
named ``us-east-1``).
"""

from __future__ import annotations

import json
from pathlib import Path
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
    sentence,
    stack,
)
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import OwnNamedBy, OwnNamedByKind, OwnNamedWith, ThreatReport
from threatcode.models.threat import ReachCertainty
from threatcode.parsers import detect_and_parse
from threatcode.parsers.terraform_plan import TerraformPlanParser

Json = dict[str, Any]

REPO = Path(__file__).resolve().parents[2]
SNAPSHOT = REPO / "tests" / "fixtures" / "agentcore_snapshot" / "shared_wildcard_role"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def by(variable: str) -> tuple[OwnNamedBy, ...]:
    return (OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, variable, OwnNamedWith.NAME),)


def assert_own(report: ThreatReport, target: str, variable: str, agent: str = "Agent") -> None:
    """``target`` is the agent's own, named by ``variable``, and no path ends in it."""
    assert not path_threats(report, target, agent), target
    assert {
        (row.own, row.own_named_by, row.own_undetermined) for row in rows(report, target, agent)
    } == {(True, by(variable), "")}


# -- A template --------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["bucket", "table", "secret"])
@pytest.mark.parametrize("variable", ["BUCKET", "AWS_REGION"])
def test_a_region_code_names_the_resource_that_states_it(
    engine: HybridEngine, kind: str, variable: str
) -> None:
    """V6's repro: a resource named ``us-east-1``, and the agent's value ``us-east-1``."""
    report = scan(engine, stack({variable: "us-east-1"}, Data=resource(kind, "us-east-1")))
    assert_own(report, "Data", variable)


@pytest.mark.parametrize("pseudo", ["AWS::Region", "AWS::AccountId"])
@pytest.mark.parametrize("spelling", ["ref", "sub"])
def test_the_same_pseudo_parameter_names_the_resource(
    engine: HybridEngine, pseudo: str, spelling: str
) -> None:
    """The same reference is the same text for certain (ACCESS-14), a Region or an account
    as much as a parameter."""
    value: object = {"Ref": pseudo} if spelling == "ref" else sub("${" + pseudo + "}")
    report = scan(engine, stack({"X": value}, Data=resource("bucket", value)))
    assert_own(report, "Data", "X")


@pytest.mark.parametrize("pseudo", ["AWS::Region", "AWS::AccountId"])
def test_a_pseudo_parameter_no_name_has_adds_no_doubt(engine: HybridEngine, pseudo: str) -> None:
    """ACCESS-16 keeps its result: a bucket whose name AWS makes, or whose name is a
    parameter, beside ``${AWS::Region}``."""
    for name in (None, {"Ref": "P"}):
        report = scan(engine, stack({"X": {"Ref": pseudo}}, Data=resource("bucket", name)))
        assert_definite_not_own(report, "Data")


@pytest.mark.parametrize("name", [None, {"Ref": "P"}, sub("${AWS::StackName}-data")])
def test_a_region_code_no_resource_states_adds_no_sentence(
    engine: HybridEngine, name: object
) -> None:
    """ACCESS-16 keeps its result: what no resource states is taken to be the Region."""
    report = scan(engine, stack({"AWS_REGION": "us-east-1"}, Data=resource("bucket", name)))
    assert_definite_not_own(report, "Data")


def test_more_than_a_region_code_still_could_name(engine: HybridEngine) -> None:
    report = scan(engine, stack({"X": "us-east-1-data"}, Data=resource("bucket", None)))
    assert_undetermined(report, "Data", sentence("Data", NOT_SET))


def test_a_region_code_a_resource_states_is_compared_as_any_text(engine: HybridEngine) -> None:
    """The rule is that of no resource at all: where a bucket states the text, the value is
    no longer taken to be the Region, and a table whose name AWS makes could have that
    text too (ACCESS-15), as it could at ``b1244fc``."""
    data = stack(
        {"X": "us-east-1"}, Data=resource("bucket", "us-east-1"), Rows=resource("table", None)
    )
    report = scan(engine, data)
    assert_own(report, "Data", "X")
    assert_undetermined(report, "Rows", sentence("Rows", NOT_SET))


def test_a_stated_pseudo_parameter_is_compared_by_its_known_form(engine: HybridEngine) -> None:
    """The same for ``${AWS::Region}``: a bucket whose name is the same pseudo parameter
    makes it a value like ``${AWS::Region}-data`` (ACCESS-16, O-1), which a table whose
    name AWS makes could be."""
    region = {"Ref": "AWS::Region"}
    data = stack({"X": region}, Data=resource("bucket", region), Rows=resource("table", None))
    report = scan(engine, data)
    assert_own(report, "Data", "X")
    text = (
        "The environment variable X of Agent holds a value which holds AWS::Region, set when "
        f"the stack is deployed, and Rows could have that value as its name, {NOT_SET}, so "
        "whether Rows is the agent's own cannot be told, and it is taken not to be."
    )
    assert_undetermined(report, "Rows", text)


def test_a_region_code_rivalled_by_a_name_the_input_does_not_state_is_contested(
    engine: HybridEngine,
) -> None:
    """The rule of a match is as before ACCESS-16: a second bucket whose name is a
    parameter could be called ``us-east-1`` too, so neither is known to be the agent's."""
    data = stack(
        {"X": "us-east-1"},
        Data=resource("bucket", "us-east-1"),
        Other=resource("bucket", {"Ref": "P"}),
    )
    report = scan(engine, data)
    for target in ("Data", "Other"):
        assert {(row.own, row.certainty) for row in rows(report, target)} == {
            (False, ReachCertainty.CONDITIONAL)
        }


def test_an_option_of_an_if_that_is_a_region_code_is_compared_where_a_resource_states_it(
    engine: HybridEngine,
) -> None:
    """The Region rule for a text option of an ``Fn::If`` beside an option the input does
    not state (ACCESS-16, O-1): the option ``us-east-1`` is taken to be the Region where no
    resource states it, and is compared where one does, as a text is (ACCESS-18, A-2): it
    is the name of Named, which Data, whose name holds the stack's name, could have too."""
    value = {"Fn::If": ["Prod", "us-east-1", sub("${AWS::AccountId}-x")]}
    # A name that could be us-east-1, and never twelve digits and -x
    open_name = sub("${AWS::StackName}-1")
    alone = stack({"X": value}, Data=resource("bucket", open_name))
    alone["Conditions"] = {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    assert_definite_not_own(scan(engine, alone), "Data")
    stated = stack(
        {"X": value}, Data=resource("bucket", open_name), Named=resource("bucket", "us-east-1")
    )
    stated["Conditions"] = alone["Conditions"]
    report = scan(engine, stated)
    text = (
        "The environment variable X of Agent can hold the name of Named, and Data could have "
        "that text as its name, which holds AWS::StackName, set when the stack is deployed, so "
        "whether Data is the agent's own cannot be told, and it is taken not to be."
    )
    assert_undetermined(report, "Data", text)


# -- A Terraform plan ----------------------------------------------------------------------------

ACCOUNT = "123456789012"
AGENTCORE = f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:"
RUNTIME = "aws_bedrockagentcore_agent_runtime.agent"
HARNESS = "aws_bedrockagentcore_harness.agent"
POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "dynamodb:GetItem", "secretsmanager:GetSecretValue"],
                "Resource": "*",
            }
        ],
    }
)
TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def instance(address: str, after: Json, unknown: Json | None = None) -> Json:
    kind, name = address.split(".")
    return {
        "address": address,
        "type": kind,
        "name": name,
        "after": after,
        "unknown": unknown or {},
    }


def bucket(name: str) -> Json:
    return instance(
        f"aws_s3_bucket.{name.replace('-', '_')}",
        {"bucket": name, "id": name, "arn": f"arn:aws:s3:::{name}", "region": "us-east-1"},
    )


def table(name: str) -> Json:
    arn = f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/{name}"
    return instance(
        f"aws_dynamodb_table.{name.replace('-', '_')}",
        {"name": name, "id": name, "arn": arn, "hash_key": "k"},
    )


def agent(environment: Json | None, unknown: object = None, kind: str = "runtime") -> list[Json]:
    """A role that reaches every bucket, table and secret, and an entry of ``kind``
    (``runtime`` or ``harness``) that runs as it with ``environment``; ``unknown`` is the
    plan's mark on that map."""
    role_arn = f"arn:aws:iam::{ACCOUNT}:role/agent-role"
    image = f"{ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com/agents:latest"
    address = RUNTIME if kind == "runtime" else HARNESS
    if kind == "runtime":
        values: Json = {
            "agent_runtime_name": "agent_a",
            "agent_runtime_id": "agent_a-AbCdEf1234",
            "agent_runtime_arn": f"{AGENTCORE}runtime/agent_a-AbCdEf1234",
            "role_arn": role_arn,
            "agent_runtime_artifact": [
                {"code_configuration": [], "container_configuration": [{"container_uri": image}]}
            ],
            "network_configuration": [{"network_mode": "PUBLIC", "network_mode_config": []}],
            "authorizer_configuration": [],
            "region": "us-east-1",
        }
    else:
        values = {
            "harness_name": "agent_a",
            "harness_id": "agent_a-Hr4Ns5Ss6T",
            "arn": f"{AGENTCORE}harness/agent_a-Hr4Ns5Ss6T",
            "execution_role_arn": role_arn,
            "environment_artifact": [{"container_configuration": [{"container_uri": image}]}],
            "environment": [
                {
                    "agentcore_runtime_environment": [
                        {"network_configuration": [{"network_mode": "PUBLIC"}]}
                    ]
                }
            ],
            "authorizer_configuration": [],
            "region": "us-east-1",
        }
    if environment is not None:
        values["environment_variables"] = environment
    marks: Json = {} if unknown is None else {"environment_variables": unknown}
    return [
        instance(
            "aws_iam_role.agent",
            {
                "name": "agent-role",
                "arn": role_arn,
                "id": "agent-role",
                "assume_role_policy": TRUST,
                "path": "/",
                "permissions_boundary": None,
                "managed_policy_arns": [],
                "inline_policy": [{"name": "access", "policy": POLICY}],
            },
        ),
        instance(address, values, marks),
    ]


def plan(instances: list[Json], configuration: Json | None = None) -> Json:
    """A plan that changes nothing, over ``instances``, with ``configuration``: for each
    address, the expressions of its arguments."""
    changes = [
        {
            "address": item["address"],
            "mode": "managed",
            "type": item["type"],
            "name": item["name"],
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "change": {
                "actions": ["no-op"],
                "before": item["after"],
                "after": item["after"],
                "after_unknown": item["unknown"],
                "before_sensitive": {},
                "after_sensitive": {},
            },
        }
        for item in instances
    ]
    planned = [
        {
            "address": item["address"],
            "mode": "managed",
            "type": item["type"],
            "name": item["name"],
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "schema_version": 0,
            "values": item["after"],
            "sensitive_values": {},
        }
        for item in instances
    ]
    data: Json = {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "planned_values": {"root_module": {"resources": planned}},
        "resource_changes": changes,
        "applyable": True,
        "complete": True,
        "errored": False,
    }
    if configuration is not None:
        data["configuration"] = {
            "provider_config": {
                "aws": {"name": "aws", "full_name": "registry.terraform.io/hashicorp/aws"}
            },
            "root_module": {
                "resources": [
                    {
                        "address": address,
                        "mode": "managed",
                        "type": address.split(".")[0],
                        "name": address.split(".")[1],
                        "provider_config_key": "aws",
                        "expressions": expressions,
                        "schema_version": 0,
                    }
                    for address, expressions in configuration.items()
                ]
            },
        }
    return data


def analyze_plan(engine: HybridEngine, data: Json) -> ThreatReport:
    graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(data))
    return engine.analyze(graph, input_file="plan.json")


@pytest.mark.parametrize(
    ("node", "address"),
    [(bucket, "aws_s3_bucket.us_east_1"), (table, "aws_dynamodb_table.us_east_1")],
    ids=["bucket", "table"],
)
def test_in_a_plan_a_region_code_names_the_resource_that_states_it(
    engine: HybridEngine, node: Any, address: str
) -> None:
    report = analyze_plan(engine, plan([*agent({"BUCKET": "us-east-1"}), node("us-east-1")]))
    assert_own(report, address, "BUCKET", RUNTIME)
    # The control: a Region code that no resource states names nothing, and adds no doubt
    report = analyze_plan(engine, plan([*agent({"BUCKET": "eu-west-1"}), node("us-east-1")]))
    assert_definite_not_own(report, address, RUNTIME)


# -- A snapshot of a deployed account ------------------------------------------------------------


def snapshot(tmp_path: Path, buckets: list[str], tables: list[str], environment: Json) -> Path:
    """``shared_wildcard_role`` with ``buckets`` and ``tables`` (no resource policy), a grant
    of the shared role on every bucket and table, and ``environment`` added to the billing
    agent's."""
    data: Json = json.loads((SNAPSHOT / "snapshot.json").read_text(encoding="utf-8"))
    calls: list[Json] = data["calls"]
    for call in calls:
        if call["operation"] == "GetAccountAuthorizationDetails":
            for role in call["result"]["pages"][0]["data"]["RoleDetailList"]:
                if role["RoleName"] == "agents-shared-runtime":
                    role["RolePolicyList"][0]["PolicyDocument"]["Statement"].append(
                        {
                            "Sid": "ReadData",
                            "Effect": "Allow",
                            "Action": ["s3:GetObject", "dynamodb:GetItem"],
                            "Resource": "*",
                        }
                    )
        if call["operation"] == "GetAgentRuntime" and call["parameters"][
            "agentRuntimeId"
        ].startswith("billing"):
            call["result"]["pages"][0]["data"]["environmentVariables"].update(environment)
    listing = next(index for index, call in enumerate(calls) if call["operation"] == "ListBuckets")
    calls[listing]["result"]["pages"][0]["data"]["Buckets"] = [
        {"Name": name, "BucketRegion": "us-east-1"} for name in buckets
    ]
    for name in buckets:
        calls.insert(
            listing + 1,
            {
                "service": "s3",
                "operation": "GetBucketPolicy",
                "parameters": {"Bucket": name},
                "result": {"outcome": "absent", "code": "NoSuchBucketPolicy"},
            },
        )
    listing = next(index for index, call in enumerate(calls) if call["operation"] == "ListTables")
    calls[listing]["result"]["pages"][0]["data"]["TableNames"] = list(tables)
    for name in tables:
        calls.insert(
            listing + 1,
            {
                "service": "dynamodb",
                "operation": "GetResourcePolicy",
                "parameters": {"ResourceArn": f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/{name}"},
                "result": {"outcome": "absent", "code": "PolicyNotFoundException"},
            },
        )
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


BILLING_AGENT = "aws_bedrockagentcore_agent_runtime.billing_agent"


@pytest.mark.parametrize(
    ("buckets", "tables", "target"),
    [
        (["us-east-1"], [], "aws_s3_bucket.us_east_1"),
        ([], ["us-east-1"], "aws_dynamodb_table.us_east_1"),
    ],
    ids=["bucket", "table"],
)
def test_in_a_snapshot_a_region_code_names_the_resource_that_states_it(
    engine: HybridEngine, tmp_path: Path, buckets: list[str], tables: list[str], target: str
) -> None:
    """V6's repro: ``AGENTCORE_PATH_DATA_READ`` at 1.0 "which is not its own" to the
    billing agent's own bucket."""
    path = snapshot(tmp_path, buckets, tables, {"BUCKET": "us-east-1"})
    report = engine.analyze(InfraGraph.from_parsed(detect_and_parse(path)), input_file=str(path))
    assert_own(report, target, "BUCKET", BILLING_AGENT)
    # The control: the same resource, and a Region code that it does not state
    other = tmp_path / "other"
    other.mkdir()
    path = snapshot(other, buckets, tables, {"BUCKET": "eu-west-1"})
    report = engine.analyze(InfraGraph.from_parsed(detect_and_parse(path)), input_file=str(path))
    assert_definite_not_own(report, target, BILLING_AGENT)

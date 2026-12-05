"""Facts of IAM roles and policies where a condition of the template (Fn::If) decides a value.

Each fact about one document as it is deployed is worked out for every way the
conditions inside it can fall (``RolePolicy.alternatives``): it is true or false when
it is so in every way, and unknown when the ways differ or one of them cannot be told.
A choice can sit at three levels (a member of a list, a statement, a document), and
one may sit inside another. Every row is run through the whole scanner, as a
CloudFormation template in JSON and in YAML with the short-form tags, and through the
role pass for the tri-state value of the fact.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from tests.test_agentcore.test_normalize_support import stored_facts
from tests.test_iam.test_roles_support import allow, cfn_role, document, template_graph
from threatcode.cli import cli
from threatcode.iam.policy import Policy
from threatcode.iam.roles import MAX_ALTERNATIVES

UNKNOWN = "unknown"
CONDITIONS = {
    "Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]},
    "Large": {"Fn::Equals": [{"Ref": "AWS::AccountId"}, "123456789012"]},
    # Conditions of their own, as many as it takes to have more ways than are listed
    **{f"C{n}": {"Fn::Equals": [{"Ref": "AWS::StackName"}, f"s{n}"]} for n in range(8)},
}
SERVICE = "bedrock-agentcore.amazonaws.com"
NO_VALUE = {"Ref": "AWS::NoValue"}
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
FULL = "arn:aws:iam::aws:policy/BedrockAgentCoreFullAccess"
READ_ONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess"
ADMIN_IN_THE_PARTITION = {"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/AdministratorAccess"}
PINNED = {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}}
PINNED_TOO = {"StringEquals": {"aws:SourceAccount": "123456789012"}}
NOT_PINNED = {"Bool": {"aws:SecureTransport": "true"}}

NO_SOURCE = "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION"
FULL_ACCESS = "AGENTCORE_ROLE_FULL_ACCESS_POLICY"


def when(yes: object, no: object, condition: str = "Prod") -> dict[str, Any]:
    return {"Fn::If": [condition, yes, no]}


def trust_of(*statements: object) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def service(principal: str = "lambda.amazonaws.com", condition: object = None) -> dict[str, Any]:
    statement: dict[str, Any] = {
        "Effect": "Allow",
        "Principal": {"Service": principal},
        "Action": "sts:AssumeRole",
    }
    if condition is not None:
        statement["Condition"] = condition
    return statement


def agent(condition: object = PINNED) -> dict[str, Any]:
    return service(SERVICE, condition)


LAMBDA_TRUST = trust_of(service())
AGENT_TRUST = trust_of(agent())


def inline_role(policy: object) -> dict[str, Any]:
    return cfn_role(
        AssumeRolePolicyDocument=LAMBDA_TRUST,
        Policies=[{"PolicyName": "p", "PolicyDocument": policy}],
    )


# -- Running a row -------------------------------------------------------------------------------


class _ShortForm(yaml.SafeDumper):
    """Writes the intrinsic functions of a template in their short form (``!If``, ``!Ref``)."""


_SHORT = {"Fn::If": "!If", "Fn::Sub": "!Sub", "Fn::Equals": "!Equals", "Ref": "!Ref"}


def _represent(dumper: yaml.SafeDumper, data: dict[str, Any]) -> yaml.Node:
    if len(data) == 1:
        ((key, value),) = data.items()
        tag = _SHORT.get(key)
        if tag is not None and isinstance(value, list):
            return dumper.represent_sequence(tag, value)
        if tag is not None and isinstance(value, str):
            return dumper.represent_scalar(tag, value)
    return dumper.represent_dict(data)


_ShortForm.add_representer(dict, _represent)


# An AgentCore resource that names no role, so that the template is an AgentCore input
MEMORY = {
    "Type": "AWS::BedrockAgentCore::Memory",
    "Properties": {"Name": "m", "EventExpiryDuration": 7},
}


def scan(resources: dict[str, Any], form: str, directory: Path) -> set[tuple[str, str]]:
    """The findings of ``threatcode scan`` on the template, as (rule, resource).

    The template also holds a memory: the role pass runs on an input that holds an
    AgentCore resource, and every other input is scanned as 1.0.0 scans it.
    """
    template = {"Conditions": CONDITIONS, "Resources": {**resources, "Memory": MEMORY}}
    if form == "json":
        path = directory / "template.json"
        path.write_text(json.dumps(template), encoding="utf-8")
    else:
        path = directory / "template.yaml"
        text = yaml.dump(template, Dumper=_ShortForm, sort_keys=False)
        assert ("!If" in text) is ("Fn::If" in json.dumps(resources))
        path.write_text(text, encoding="utf-8")
    output = directory / "report.json"
    result = CliRunner().invoke(
        cli, ["scan", str(path), "--no-llm", "-f", "json", "-o", str(output), "--fail-on", "none"]
    )
    report = json.loads(output.read_text(encoding="utf-8"))
    # Under --fail-on none findings do not gate: 0, and never an input error
    assert result.exit_code == 0, (report["coverage"]["errors"], result.output)
    return {(threat["rule_id"], threat["resource_address"]) for threat in report["threats"]}


def fact(resources: dict[str, Any], address: str, name: str) -> object:
    graph = template_graph(resources, Conditions=CONDITIONS)
    node = graph.get_node(address)
    assert node is not None
    return (stored_facts(node.properties) or {}).get(name)


def assert_finding_follows(
    resources: dict[str, Any],
    address: str,
    name: str,
    rule: str,
    expected: object,
    form: str,
    tmp_path: Path,
    *,
    fires_on: object = True,
) -> None:
    assert fact(resources, address, name) == expected
    fired = (rule, address) in scan(resources, form, tmp_path)
    assert fired is (expected == fires_on)


FORMS = pytest.mark.parametrize("form", ["json", "yaml"])


# -- grants_all_actions --------------------------------------------------------------------------


def test_the_ways_are_the_assignments_of_the_conditions() -> None:
    """Six conditions are 64 ways, seven are more than are listed, however often used."""

    def ways(count: int, uses: int) -> object:
        statements = [
            allow(when("s3:GetObject", "s3:PutObject", f"C{n}"))
            for n in range(count)
            for _ in range(uses)
        ]
        graph = template_graph({"Role": inline_role(document(*statements))}, Conditions=CONDITIONS)
        (role,) = graph.roles.roles
        (policy,) = role.identity
        return None if policy.too_many_ways else len(policy.alternatives)

    assert ways(1, 5) == 2
    assert ways(6, 1) == ways(6, 3) == MAX_ALTERNATIVES == 64
    assert ways(7, 1) is None


# -- More ways than are listed -------------------------------------------------------------------


def test_a_document_without_a_choice_is_its_only_way() -> None:
    graph = template_graph({"Role": inline_role(document(allow("*")))}, Conditions=CONDITIONS)
    (role,) = graph.roles.roles
    (policy,) = role.identity
    assert policy.alternatives == ()
    assert policy.each_way() == (policy.document,)


def test_the_ways_of_a_document_are_read_without_the_marks_of_a_choice() -> None:
    policy_document = document(allow(when("*", "s3:GetObject")), allow("sqs:SendMessage"))
    graph = template_graph({"Role": inline_role(policy_document)}, Conditions=CONDITIONS)
    (role,) = graph.roles.roles
    (policy,) = role.identity
    ways = policy.each_way()
    assert ways is not None and len(ways) == 2
    for way in ways:
        assert isinstance(way, Policy)
        assert not any(statement.assumed for statement in way.statements)
    # The policy the evaluator takes still marks the statement a condition decides
    assert isinstance(policy.document, Policy)
    assert [statement.assumed for statement in policy.document.statements] == [True, False]


# -- trust_allows_anyone -------------------------------------------------------------------------

# -- trust_has_source_condition ------------------------------------------------------------------

SOURCE_ROWS = [
    pytest.param(when(trust_of(agent()), trust_of(agent(PINNED_TOO))), True, id="document: both"),
    pytest.param(when(trust_of(agent()), trust_of(agent(None))), UNKNOWN, id="document: one"),
    pytest.param(
        when(trust_of(agent(None)), trust_of(agent(NOT_PINNED))), False, id="document: neither"
    ),
    pytest.param(trust_of(agent(when(PINNED, PINNED_TOO))), True, id="condition: both"),
    pytest.param(trust_of(agent(when(PINNED, NOT_PINNED))), UNKNOWN, id="condition: one"),
    pytest.param(trust_of(agent(when(NOT_PINNED, NO_VALUE))), False, id="condition: neither"),
    pytest.param(trust_of(when(agent(), agent(None))), UNKNOWN, id="statement: one"),
    pytest.param(trust_of(when(agent(), agent(PINNED_TOO))), True, id="statement: both"),
]


@FORMS
@pytest.mark.parametrize(("trust", "expected"), SOURCE_ROWS)
def test_a_trust_without_a_source_pin_is_a_finding_exactly_when_no_way_pins(
    trust: object, expected: object, form: str, tmp_path: Path
) -> None:
    resources = {"Role": cfn_role(AssumeRolePolicyDocument=trust)}
    assert fact(resources, "Role", "is_agentcore_execution_role") is True
    assert_finding_follows(
        resources,
        "Role",
        "trust_has_source_condition",
        NO_SOURCE,
        expected,
        form,
        tmp_path,
        fires_on=False,
    )


def test_a_way_in_which_the_service_is_not_let_in_leaves_the_pin_open() -> None:
    resources = {"Role": cfn_role(AssumeRolePolicyDocument=when(AGENT_TRUST, LAMBDA_TRUST))}
    assert fact(resources, "Role", "is_agentcore_execution_role") is True
    assert fact(resources, "Role", "trust_has_source_condition") == UNKNOWN


# -- attaches_full_access_policy -----------------------------------------------------------------

FULL_ACCESS_ROWS = [
    pytest.param([ADMIN], True, id="written out"),
    pytest.param([when(ADMIN, NO_VALUE)], UNKNOWN, id="member: or nothing"),
    pytest.param([when(ADMIN, READ_ONLY)], UNKNOWN, id="member: or another"),
    pytest.param([when(ADMIN, FULL)], True, id="member: two full-access policies"),
    pytest.param([when(ADMIN, ADMIN_IN_THE_PARTITION)], True, id="member: the same policy"),
    pytest.param([when(READ_ONLY, NO_VALUE)], False, id="member: neither"),
    pytest.param(when([ADMIN], [ADMIN_IN_THE_PARTITION]), True, id="list: the same policy"),
    pytest.param(when([ADMIN], [READ_ONLY]), UNKNOWN, id="list: one way"),
    pytest.param(when([ADMIN, READ_ONLY], [FULL]), True, id="list: a full-access one each way"),
    pytest.param(when([READ_ONLY], NO_VALUE), False, id="list: neither"),
    pytest.param(
        [when(when(ADMIN, FULL, "Large"), ADMIN)], True, id="member: nested, full access always"
    ),
]


@FORMS
@pytest.mark.parametrize(("arns", "expected"), FULL_ACCESS_ROWS)
def test_a_full_access_policy_is_a_finding_exactly_when_every_way_attaches_one(
    arns: object, expected: object, form: str, tmp_path: Path
) -> None:
    resources = {"Role": cfn_role(AssumeRolePolicyDocument=AGENT_TRUST, ManagedPolicyArns=arns)}
    assert_finding_follows(
        resources, "Role", "attaches_full_access_policy", FULL_ACCESS, expected, form, tmp_path
    )


@pytest.mark.parametrize(
    ("arns", "certain"),
    [
        pytest.param([when(ADMIN, NO_VALUE)], False, id="one way"),
        pytest.param([when(ADMIN, ADMIN_IN_THE_PARTITION)], True, id="every way"),
        pytest.param(when([ADMIN, READ_ONLY], [ADMIN_IN_THE_PARTITION]), True, id="every list"),
    ],
)
def test_a_managed_policy_a_condition_chooses_is_attached_under_it(
    arns: object, certain: bool
) -> None:
    """What the evaluator is given: the attachment is conditional unless every way has it."""
    resources = {"Role": cfn_role(AssumeRolePolicyDocument=AGENT_TRUST, ManagedPolicyArns=arns)}
    graph = template_graph(resources, Conditions=CONDITIONS)
    (role,) = graph.roles.roles
    attached = role.policy(ADMIN)
    assert attached is not None
    assert (not attached.assumptions) is certain

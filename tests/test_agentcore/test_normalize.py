"""The normalizer: from the properties of an AgentCore resource to its derived facts.

Every test here goes through a real parser: a small CloudFormation template through
``CloudFormationParser``, a plan through ``TerraformPlanParser``, a body through
``TerraformHCLParser``. The plans are built by ``plan_of`` in the shape Terraform
writes, and one test holds that shape to the plans Terraform made for the fixtures.

The first half is driven by the fact table: for every reading of every fact, in both
dialects, the value the table names is the value the normalizer gives. The second half
is what the table says in prose: the tri-state rules, the facts with a rule of their
own, the references, and what a failure leaves behind.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from threatcode.agentcore import model, normalize, tc_facts, validators
from threatcode.agentcore.model import Kind
from threatcode.agentcore.normalize import (
    KIND_FACT,
    PROBLEM_FACT,
    TC_KEY,
    UNKNOWN,
    Dialect,
    Normalized,
    cedar_permits_everything,
    derivation_plan,
    link_facts,
    with_facts,
)
from threatcode.agentcore.tc_facts import Carrier, DerivedFact, Deriver, FactType, Reading
from threatcode.agentcore.validators import SchemaRow
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir import nodes
from threatcode.ir._build import Unknowns, text_scalar
from threatcode.ir.catalog import aws as catalog_aws
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import NodeCategory, TrustZone, categorize_resource, infer_trust_zone
from threatcode.ir.resolved import (
    Choice,
    GapReason,
    ListValue,
    MapValue,
    NodeAttribute,
    Read,
    Scalar,
    Unknown,
    UnknownReason,
)
from threatcode.parsers._cfn_properties import RAW_KEY
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser


def unknown_map(reason: UnknownReason, detail: str = "", reads: Iterable[Read] = ()) -> MapValue:
    """The resolved properties of a resource that is unknown as a whole, for this reason."""
    return Unknowns("subject").whole(reason, detail, reads)


KINDS = tuple(kind for kind in Kind if kind is not Kind.OTHER)
STORED = {tc_facts.TRUE: True, tc_facts.FALSE: False}
SUBJECT = "Subject"

# -- Building input ----------------------------------------------------------------------

TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
# What a template under test holds beside its subject
OTHERS: dict[str, Any] = {
    "Role": {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": TRUST}},
    "OtherRole": {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": TRUST}},
    "Key": {"Type": "AWS::KMS::Key", "Properties": {"Description": "a key"}},
}
PARAMETERS = {"Param": {"Type": "String"}, "ListParam": {"Type": "CommaDelimitedList"}}
CONDITIONS = {"Cond": {"Fn::Equals": [{"Ref": "Param"}, "yes"]}}

PARAM = {"Ref": "Param"}
NO_VALUE = {"Ref": "AWS::NoValue"}
ROLE_ARN = {"Fn::GetAtt": ["Role", "Arn"]}


def template(resources: dict[str, Any], **sections: Any) -> dict[str, Any]:
    return {
        "Parameters": PARAMETERS,
        "Conditions": CONDITIONS,
        "Resources": {**OTHERS, **resources},
        **sections,
    }


def cfn_parse(resources: dict[str, Any], **sections: Any) -> ParsedOutput:
    return CloudFormationParser(resolve=True).parse(template(resources, **sections))


def cfn(kind: Kind, properties: Any, **others: Any) -> dict[str, Any]:
    """The facts of one CloudFormation resource of a kind, parsed as part of a template."""
    subject = {"Type": model.resource_type(kind).cloudformation, "Properties": properties}
    parsed = cfn_parse({SUBJECT: subject, **others})
    return facts_of(parsed, SUBJECT)


def facts_of(parsed: ParsedOutput, address: str) -> dict[str, Any]:
    (resource,) = (item for item in parsed.resources if item.address == address)
    stored = support.facts_in(resource.properties)
    assert isinstance(stored, dict)
    return stored


def condition(when_true: Any, when_false: Any) -> dict[str, Any]:
    return {"Fn::If": ["Cond", when_true, when_false]}


def nest(path: str, leaf: Any, dialect: Dialect) -> dict[str, Any]:
    """Properties that hold ``leaf`` at a path of the fact table, in the shape of a dialect.

    In Terraform a nested block is a list with one item, as plan JSON writes it.
    """
    first, *rest = path.split(".")
    value = leaf
    for step in reversed(rest):
        if step == "*":
            value = [value]
        elif dialect is Dialect.TERRAFORM:
            value = [{step: value}]
        else:
            value = {step: value}
    return {first: value}


def _plan_resource(address: str, values: Any) -> dict[str, Any]:
    type_name, name = address.split(".")
    return {
        "address": address,
        "mode": "managed",
        "type": type_name,
        "name": name,
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "schema_version": 0,
        "values": values,
    }


# The resources a plan under test holds beside its subject, for its expressions to read
PLAN_OTHERS = ("aws_iam_role.agent", "aws_iam_role.other", "aws_kms_key.key")


def plan_of(
    type_name: str,
    values: Any,
    unknown: Any = None,
    expressions: dict[str, Any] | None = None,
    *,
    marks: bool = True,
    others: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """A plan with one subject, as ``terraform show -json`` writes one.

    ``unknown`` is the subject's ``after_unknown`` and ``expressions`` what its
    configuration assigns. Without ``marks`` the plan holds no ``resource_changes``.
    ``others`` adds resources by address, each with ``values``, ``unknown`` and
    ``expressions``.
    """
    subject = f"{type_name}.subject"
    listed: dict[str, dict[str, Any]] = {
        subject: {"values": values, "unknown": unknown or {}, "expressions": expressions or {}},
        **{address: {"values": {"name": address}} for address in PLAN_OTHERS},
        **(others or {}),
    }
    resources = [_plan_resource(address, item["values"]) for address, item in listed.items()]
    changes = [
        {
            **{key: value for key, value in resource.items() if key != "values"},
            "change": {
                "actions": ["create"],
                "before": None,
                "after": resource["values"],
                "after_unknown": listed[resource["address"]].get("unknown") or {},
            },
        }
        for resource in resources
    ]
    configuration = [
        {
            **{key: value for key, value in resource.items() if key != "values"},
            "provider_config_key": "aws",
            "expressions": listed[resource["address"]].get("expressions") or {},
        }
        for resource in resources
    ]
    plan: dict[str, Any] = {
        "format_version": "1.2",
        "terraform_version": "1.17.2",
        "planned_values": {"root_module": {"resources": resources}},
        "configuration": {
            "provider_config": {
                "aws": {"name": "aws", "full_name": "registry.terraform.io/hashicorp/aws"}
            },
            "root_module": {"resources": configuration},
        },
    }
    if marks:
        plan["resource_changes"] = changes
    return plan


def reads(*names: str) -> dict[str, Any]:
    """The expression of an argument that refers to resources, as a plan records it."""
    references: list[str] = []
    for name in names:
        references += [name, name.rsplit(".", 1)[0]]
    return {"references": references}


def tf(kind: Kind, values: Any, unknown: Any = None, expressions: Any = None, **more: Any) -> Any:
    """The facts of one planned Terraform resource of a kind."""
    type_name = model.resource_type(kind).terraform
    parsed = TerraformPlanParser(resolve=True).parse(
        plan_of(type_name, values, unknown, expressions, **more)
    )
    return facts_of(parsed, f"{type_name}.subject")


def hcl(kind: Kind, body: Any) -> dict[str, Any]:
    """The facts of one resource of a raw Terraform file, written in Terraform's JSON
    syntax: a string without an interpolation or a directive is a literal, and every
    other one an expression."""
    type_name = model.resource_type(kind).terraform
    parsed = TerraformHCLParser(resolve=True).parse({"resource": {type_name: {"subject": body}}})
    return facts_of(parsed, f"{type_name}.subject")


def facts_in(dialect: Dialect, kind: Kind, properties: dict[str, Any]) -> dict[str, Any]:
    return cfn(kind, properties) if dialect is Dialect.CLOUDFORMATION else tf(kind, properties)


def stored(value: str) -> bool | str:
    """A value as the fact table writes it, as it is stored under ``_tc``."""
    return STORED.get(value, value)


def readings(dialect: Dialect) -> Iterator[tuple[Kind, DerivedFact, Reading]]:
    for kind in KINDS:
        for fact, reading in derivation_plan(dialect, kind):
            yield kind, fact, reading


def _ids(dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading, *more: str) -> str:
    return "-".join([dialect.value, kind.value, fact.name, reading.path, *more])


def _cases(field: str) -> list[Any]:
    """One case per reading that has ``field``: a literal of ``values``, or the field itself."""
    cases = []
    for dialect in Dialect:
        for kind, fact, reading in readings(dialect):
            if field == "values":
                cases += [
                    pytest.param(
                        dialect,
                        kind,
                        fact,
                        reading,
                        literal,
                        value,
                        id=_ids(dialect, kind, fact, reading, literal),
                    )
                    for literal, value in reading.values
                ]
            elif getattr(reading, field) is not None:
                cases.append(
                    pytest.param(
                        dialect, kind, fact, reading, id=_ids(dialect, kind, fact, reading)
                    )
                )
    return cases


# -- The fact table, reading by reading --------------------------------------------------


class TestEveryReadingOfTheTable:
    """What a reading names is what the normalizer gives, for every reading there is."""

    @pytest.mark.parametrize(
        ("dialect", "kind", "fact", "reading", "literal", "value"), _cases("values")
    )
    def test_a_literal_the_table_lists_gives_its_value(
        self,
        dialect: Dialect,
        kind: Kind,
        fact: DerivedFact,
        reading: Reading,
        literal: str,
        value: str,
    ) -> None:
        found = facts_in(dialect, kind, nest(reading.path, literal, dialect))

        assert found[fact.name] == stored(value)
        assert type(found[fact.name]) is type(stored(value))

    @pytest.mark.parametrize(
        ("dialect", "kind", "fact", "reading", "literal", "value"), _cases("values")
    )
    def test_a_literal_the_table_does_not_list_is_unknown(
        self,
        dialect: Dialect,
        kind: Kind,
        fact: DerivedFact,
        reading: Reading,
        literal: str,
        value: str,
    ) -> None:
        """AWS adds enum values faster than a snapshot is refreshed."""
        for unlisted in (f"{literal}_V2", literal.lower(), literal.title(), f" {literal}"):
            found = facts_in(dialect, kind, nest(reading.path, unlisted, dialect))
            assert found[fact.name] == UNKNOWN, unlisted

    @pytest.mark.parametrize(("dialect", "kind", "fact", "reading"), _cases("present"))
    def test_a_property_that_holds_an_entry_gives_the_value_for_present(
        self, dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading
    ) -> None:
        found = facts_in(dialect, kind, nest(reading.path, ["an entry"], dialect))

        assert reading.present is not None
        assert found[fact.name] == stored(reading.present)

    @pytest.mark.parametrize(("dialect", "kind", "fact", "reading"), _cases("computed"))
    def test_an_expression_known_after_apply_gives_the_value_for_computed(
        self, dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading
    ) -> None:
        assert dialect is Dialect.TERRAFORM and "." not in reading.path
        assigned = {reading.path: reads("aws_iam_role.agent.arn")}

        found = tf(kind, {}, {reading.path: True}, assigned)

        assert reading.computed is not None
        assert found[fact.name] == stored(reading.computed)

    @pytest.mark.parametrize("dialect", Dialect)
    @pytest.mark.parametrize("kind", KINDS)
    def test_a_resource_that_sets_nothing_has_the_values_for_absent(
        self, dialect: Dialect, kind: Kind
    ) -> None:
        """Where every reading of a fact says what "not set" means, and they agree."""
        found = facts_in(dialect, kind, {})
        by_fact: dict[str, set[str | None]] = {}
        for fact, reading in derivation_plan(dialect, kind):
            by_fact.setdefault(fact.name, set()).add(reading.absent)

        assert found[KIND_FACT] == kind.value
        for name, values in by_fact.items():
            decided = values - {None}
            if name in normalize._EVALUATORS and name != "has_literal_secret_env":
                continue
            wanted = stored(decided.pop()) if len(decided) == 1 else UNKNOWN
            assert found[name] == wanted, name

    def test_what_a_resource_that_sets_nothing_has_is_written_here(self) -> None:
        """The same, spelt out for the kinds that have rules."""
        runtime = {
            "kind": "runtime",
            "inbound_auth": "aws_iam",
            "jwt_issuer_only": False,
            "network_mode": "unknown",
            "has_literal_secret_env": False,
            "execution_role": "unknown",
        }
        gateway = {
            "kind": "gateway",
            "inbound_auth": "unknown",
            "jwt_issuer_only": "unknown",
            "execution_role": "unknown",
            "policy_engine_mode": "none",
            "policy_engine": "unknown",
            "debug_exceptions": False,
            "uses_customer_managed_key": False,
        }
        target = {
            "kind": "gateway_target",
            "target_kind": "unknown",
            "credential_provider_type": "none",
            "gateway": "unknown",
            "lambda_function": "unknown",
            "runtime": "unknown",
        }
        for dialect in Dialect:
            assert facts_in(dialect, Kind.RUNTIME, {}) == runtime
            assert facts_in(dialect, Kind.GATEWAY, {}) == gateway
            assert facts_in(dialect, Kind.GATEWAY_TARGET, {}) == target
        assert cfn(Kind.POLICY, {}) == {
            "kind": "policy",
            "policy_engine": "unknown",
            "enforcement_mode": "active",
            "ignores_validation_findings": False,
            "permits_everything": "unknown",
        }
        assert tf(Kind.POLICY, {})["enforcement_mode"] == UNKNOWN
        assert cfn(Kind.WORKLOAD_IDENTITY, {}) == {"kind": "workload_identity"}

    def test_the_plans_built_here_have_the_shape_of_the_plans_terraform_makes(self) -> None:
        """Every AgentCore resource of the fixture plans, rebuilt with ``plan_of``."""
        compared = 0
        for name in support.NAMES:
            plan = support.loaded(name, "plan.json")
            unknown = {
                change["address"]: change["change"]["after_unknown"]
                for change in plan["resource_changes"]
            }
            expressions = {
                resource["address"]: resource["expressions"]
                for resource in plan["configuration"]["root_module"]["resources"]
            }
            real = {item.address: item for item in support.parsed(name, "plan.json").resources}
            for resource in plan["planned_values"]["root_module"]["resources"]:
                kind = model.kind_of_terraform_type(resource["type"])
                if kind in (None, Kind.OTHER):
                    continue
                address = resource["address"]
                rebuilt = tf(kind, resource["values"], unknown[address], expressions[address])
                wanted = support.facts_in(real[address].properties)
                for fact in tc_facts.facts_of_kind(kind):
                    # The plan built here does not hold what the real one refers to
                    if fact.type is FactType.REFERENCE or fact.deriver is Deriver.GRAPH:
                        rebuilt.pop(fact.name, None)
                        wanted.pop(fact.name, None)
                assert rebuilt == wanted, address
                compared += 1
        assert compared == 58


# -- Tri-state: what the input shows and what it does not ----------------------------------


class TestIsItSet:
    """``uses_customer_managed_key`` on a gateway: the facts that ask whether a property is set."""

    @pytest.mark.parametrize(
        "value",
        [
            "arn:aws:kms:us-east-1:123456789012:key/1234",
            {"Ref": "Key"},
            {"Fn::GetAtt": ["Key", "Arn"]},
            {"Fn::Sub": "arn:aws:kms:${AWS::Region}:${AWS::AccountId}:key/${Key}"},
            PARAM,
            {"Fn::ImportValue": "shared-key-arn"},
            {"Fn::FindInMap": ["Keys", PARAM, "Arn"]},
            {"Fn::Select": [0, {"Ref": "ListParam"}]},
            "{{resolve:ssm:/keys/gateway}}",
            condition({"Ref": "Key"}, {"Fn::GetAtt": ["Key", "Arn"]}),
        ],
        ids=lambda value: json.dumps(value)[:40],
    )
    def test_a_value_of_any_kind_is_a_key_that_is_set(self, value: Any) -> None:
        assert cfn(Kind.GATEWAY, {"KmsKeyArn": value})["uses_customer_managed_key"] is True

    @pytest.mark.parametrize("properties", [{}, {"KmsKeyArn": NO_VALUE}, {"KmsKeyArn": None}])
    def test_the_template_shows_that_no_key_is_set(self, properties: dict[str, Any]) -> None:
        assert cfn(Kind.GATEWAY, properties)["uses_customer_managed_key"] is False

    @pytest.mark.parametrize(
        "value",
        [
            condition({"Ref": "Key"}, NO_VALUE),
            condition(NO_VALUE, "arn:aws:kms:us-east-1:123456789012:key/1234"),
            "",
            {"Ref": "NothingOfThatName"},
            {"Fn::GetAtt": "malformed"},
        ],
        ids=lambda value: json.dumps(value)[:40],
    )
    def test_what_does_not_show_whether_a_key_is_set_is_unknown(self, value: Any) -> None:
        assert cfn(Kind.GATEWAY, {"KmsKeyArn": value})["uses_customer_managed_key"] == UNKNOWN

    def test_a_property_under_a_condition_that_sets_it_either_way_is_set(self) -> None:
        """Whatever the condition decides, the answer is the same, so it is definite."""
        both = condition(
            {"NetworkMode": "PUBLIC", "NetworkModeConfig": NO_VALUE}, {"NetworkMode": "PUBLIC"}
        )
        differ = condition({"NetworkMode": "PUBLIC"}, {"NetworkMode": "VPC"})

        assert cfn(Kind.RUNTIME, {"NetworkConfiguration": both})["network_mode"] == "public"
        assert cfn(Kind.RUNTIME, {"NetworkConfiguration": differ})["network_mode"] == UNKNOWN
        mode = condition("FAIL_ON_ANY_FINDINGS", NO_VALUE)
        assert cfn(Kind.POLICY, {"ValidationMode": mode})["ignores_validation_findings"] is False
        mode = condition("IGNORE_ALL_FINDINGS", NO_VALUE)
        assert cfn(Kind.POLICY, {"ValidationMode": mode})["ignores_validation_findings"] == UNKNOWN


class TestTerraformValues:
    def test_an_argument_that_is_null_in_a_marked_plan_is_not_set(self) -> None:
        found = tf(Kind.GATEWAY, {"kms_key_arn": None, "exception_level": None})

        assert found["uses_customer_managed_key"] is False
        assert found["debug_exceptions"] is False

    def test_an_assigned_expression_is_set_and_its_value_is_unknown(self) -> None:
        """The decision of the brief: computed but assigned counts as set."""
        assigned = {"kms_key_arn": reads("aws_kms_key.key.arn")}

        found = tf(Kind.GATEWAY, {}, {"kms_key_arn": True, "authorizer_type": True}, assigned)

        assert found["uses_customer_managed_key"] is True
        # Every other fact is unknown for a value that is known after apply
        assert found["inbound_auth"] == UNKNOWN

    def test_a_value_the_provider_computes_without_an_expression_is_not_shown_to_be_set(
        self,
    ) -> None:
        """An argument that is optional and computed is unknown in a plan that does not set it.

        ``environment_variables`` of a harness is one: see the plan of the harness fixture.
        """
        assert tf(Kind.GATEWAY, {}, {"kms_key_arn": True})["uses_customer_managed_key"] == UNKNOWN
        harness = tf(Kind.HARNESS, {}, {"environment_variables": True})
        assert harness["has_literal_secret_env"] == UNKNOWN

    def test_a_plan_without_unknown_marks_shows_no_absence(self) -> None:
        found = tf(Kind.GATEWAY, {"authorizer_type": "NONE"}, marks=False)

        assert found["inbound_auth"] == "none"
        assert found["uses_customer_managed_key"] == UNKNOWN
        assert found["policy_engine_mode"] == UNKNOWN
        assert found["debug_exceptions"] == UNKNOWN

    def test_a_block_is_a_list_and_an_empty_list_is_no_block(self) -> None:
        gateway = {"policy_engine_configuration": [], "authorizer_configuration": []}
        engine = {"policy_engine_configuration": [{"mode": "LOG_ONLY"}]}

        assert tf(Kind.GATEWAY, gateway)["policy_engine_mode"] == "none"
        assert tf(Kind.GATEWAY, engine)["policy_engine_mode"] == "log_only"

    def test_blocks_that_disagree_are_unknown(self) -> None:
        two = {"network_configuration": [{"network_mode": "PUBLIC"}, {"network_mode": "VPC"}]}
        same = {"network_configuration": [{"network_mode": "VPC"}, {"network_mode": "VPC"}]}

        assert tf(Kind.RUNTIME, two)["network_mode"] == UNKNOWN
        assert tf(Kind.RUNTIME, same)["network_mode"] == "vpc"

    def test_a_raw_file_knows_its_literals_and_no_expression(self) -> None:
        body = {
            "authorizer_type": "NONE",
            "role_arn": "${aws_iam_role.agent.arn}",
            "kms_key_arn": "${var.key_arn}",
            "exception_level": "DEBUG",
        }

        found = hcl(Kind.GATEWAY, body)

        assert found["inbound_auth"] == "none"
        assert found["debug_exceptions"] is True
        assert found["policy_engine_mode"] == "none"
        # An expression of a raw file is not evaluated: it may well be null
        assert found["uses_customer_managed_key"] == UNKNOWN
        assert found["execution_role"] == UNKNOWN
        assert hcl(Kind.GATEWAY, {"authorizer_type": "NONE"})["uses_customer_managed_key"] is False

    def test_a_dynamic_block_leaves_what_it_generates_unknown(self) -> None:
        body = {
            "dynamic": [{"policy_engine_configuration": {"for_each": "${var.engines}"}}],
            "authorizer_type": "AWS_IAM",
        }

        assert hcl(Kind.GATEWAY, body)["policy_engine_mode"] == UNKNOWN


class TestNamedValues:
    def test_a_parameter_a_condition_and_a_reference_are_no_literal(self) -> None:
        for value in (PARAM, condition("NONE", "AWS_IAM"), {"Ref": "Key"}, 7, True, ["NONE"]):
            assert cfn(Kind.GATEWAY, {"AuthorizerType": value})["inbound_auth"] == UNKNOWN

    def test_the_policy_engine_of_a_gateway(self) -> None:
        engine = {"Arn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:policy-engine/e"}
        cases: list[tuple[Any, str]] = [
            ({**engine, "Mode": "ENFORCE"}, "enforce"),
            ({**engine, "Mode": "LOG_ONLY"}, "log_only"),
            ({**engine, "Mode": "AUDIT"}, UNKNOWN),
            ({**engine, "Mode": PARAM}, UNKNOWN),
            (engine, UNKNOWN),
            (PARAM, UNKNOWN),
            (condition({**engine, "Mode": "ENFORCE"}, NO_VALUE), UNKNOWN),
            ({}, "none"),
            (NO_VALUE, "none"),
        ]
        for value, wanted in cases:
            found = cfn(Kind.GATEWAY, {"PolicyEngineConfiguration": value})
            assert found["policy_engine_mode"] == wanted, value

    def test_the_inbound_auth_of_a_runtime_follows_its_authorizer(self) -> None:
        jwt = {"CustomJWTAuthorizer": {"DiscoveryUrl": "https://login.example.com"}}
        cases: list[tuple[dict[str, Any], str]] = [
            ({}, "aws_iam"),
            ({"AuthorizerConfiguration": jwt}, "custom_jwt"),
            # An authorizer of a kind the table does not know
            ({"AuthorizerConfiguration": {"SomethingNew": {"A": "b"}}}, UNKNOWN),
            ({"AuthorizerConfiguration": PARAM}, UNKNOWN),
            ({"AuthorizerConfiguration": condition(jwt, NO_VALUE)}, UNKNOWN),
        ]
        for kind in (Kind.RUNTIME, Kind.HARNESS):
            for properties, wanted in cases:
                assert cfn(kind, properties)["inbound_auth"] == wanted, properties

    def test_the_kind_of_a_target_is_the_one_member_that_is_present(self) -> None:
        server = {"Endpoint": "https://mcp.example.com/mcp"}
        function = {"LambdaArn": "arn:aws:lambda:us-east-1:123456789012:function:f"}

        def kind_of(configuration: Any) -> Any:
            return cfn(Kind.GATEWAY_TARGET, {"TargetConfiguration": configuration})["target_kind"]

        assert kind_of({"Mcp": {"McpServer": server}}) == "mcp_server"
        assert kind_of({"Mcp": {"Lambda": function}}) == "mcp_lambda"
        assert kind_of({"Mcp": {"McpServer": server, "Lambda": function}}) == UNKNOWN
        assert kind_of({"Mcp": {"McpServer": server, "Lambda": condition(function, NO_VALUE)}}) == (
            UNKNOWN
        )
        assert kind_of({"Mcp": {"SomethingNew": server}}) == UNKNOWN
        assert kind_of({"Mcp": {}}) == UNKNOWN
        assert kind_of(PARAM) == UNKNOWN

    def test_the_credentials_of_a_target(self) -> None:
        def credentials(*types: Any) -> Any:
            entries = [{"CredentialProviderType": item} for item in types]
            properties = {"CredentialProviderConfigurations": entries}
            return cfn(Kind.GATEWAY_TARGET, properties)["credential_provider_type"]

        assert credentials() == "none"
        assert credentials("API_KEY") == "api_key"
        assert credentials("API_KEY", "API_KEY") == "api_key"
        assert credentials("API_KEY", "OAUTH") == UNKNOWN
        assert credentials("API_KEY", PARAM) == UNKNOWN
        assert credentials("PASSKEY") == UNKNOWN
        blocks = {"api_key": [{"provider_arn": "arn"}], "oauth": [], "gateway_iam_role": []}
        planned = tf(Kind.GATEWAY_TARGET, {"credential_provider_configuration": [blocks]})
        assert planned["credential_provider_type"] == "api_key"
        two = {**blocks, "oauth": [{"provider_arn": "arn"}]}
        planned = tf(Kind.GATEWAY_TARGET, {"credential_provider_configuration": [two]})
        assert planned["credential_provider_type"] == UNKNOWN


class TestWhatTheInputDoesNotShow:
    """A value of the wrong shape and a container that may hold more show no absence."""

    HOLE = Scalar((Unknown(UnknownReason.BUDGET),))

    @staticmethod
    def facts(kind: Kind, dialect: Dialect, entries: dict[str, Any]) -> dict[str, Any]:
        names = model.resource_type(kind)
        source = names.cloudformation if dialect is Dialect.CLOUDFORMATION else names.terraform
        resolved = MapValue(tuple(entries.items()))
        found = support.facts_in(normalize.normalize(dialect, source, {}, resolved).properties)
        assert isinstance(found, dict)
        return found

    def test_what_lies_below_a_value_of_the_wrong_shape_is_not_absent(self) -> None:
        """Text, or a list, where a mapping belongs: its members are not "not set"."""
        gateway: dict[str, Any] = {"AuthorizerType": "CUSTOM_JWT"}
        assert cfn(Kind.GATEWAY, gateway)["jwt_issuer_only"] is True
        for wrong in ("text", 7, [{"CustomJWTAuthorizer": {}}], PARAM):
            gateway["AuthorizerConfiguration"] = wrong
            assert cfn(Kind.GATEWAY, gateway)["jwt_issuer_only"] == UNKNOWN, wrong

        everything = {"Cedar": {"Statement": "permit(principal, action, resource);"}}
        assert cfn(Kind.POLICY, {"Definition": everything})["permits_everything"] is True
        odd = {**everything, "Policy": "text"}
        assert cfn(Kind.POLICY, {"Definition": odd})["permits_everything"] == UNKNOWN

    def test_a_list_that_may_hold_more_is_not_judged_by_what_it_lists(self) -> None:
        api_key = MapValue((("CredentialProviderType", text_scalar("API_KEY")),))
        name = "CredentialProviderConfigurations"
        target = Kind.GATEWAY_TARGET

        def credentials(entries: ListValue) -> Any:
            found = self.facts(target, Dialect.CLOUDFORMATION, {name: entries})
            return found["credential_provider_type"]

        assert credentials(ListValue((api_key,))) == "api_key"
        assert credentials(ListValue((api_key,), self.HOLE)) == UNKNOWN
        assert credentials(ListValue(())) == "none"
        assert credentials(ListValue((), self.HOLE)) == UNKNOWN

    def test_a_block_beside_a_dynamic_block_of_its_name_is_not_the_only_one(self) -> None:
        written = {"network_configuration": [{"network_mode": "PUBLIC"}]}
        generated = {"dynamic": [{"network_configuration": {"for_each": "${var.networks}"}}]}

        assert hcl(Kind.RUNTIME, written)["network_mode"] == "public"
        assert hcl(Kind.RUNTIME, {**written, **generated})["network_mode"] == UNKNOWN

    def test_a_mapping_that_may_hold_more_shows_no_absence(self) -> None:
        variables = (("LOG_LEVEL", text_scalar("info")),)
        key = "EnvironmentVariables"

        def secret(value: MapValue) -> Any:
            found = self.facts(Kind.RUNTIME, Dialect.CLOUDFORMATION, {key: value})
            return found["has_literal_secret_env"]

        assert secret(MapValue(variables)) is False
        assert secret(MapValue(variables, self.HOLE)) == UNKNOWN

    def test_restrictions_and_statements_that_may_hold_more(self) -> None:
        def issuer_only(audience: ListValue) -> Any:
            authorizer = MapValue((("AllowedAudience", audience),))
            entries = {
                "AuthorizerType": text_scalar("CUSTOM_JWT"),
                "AuthorizerConfiguration": MapValue((("CustomJWTAuthorizer", authorizer),)),
            }
            return self.facts(Kind.GATEWAY, Dialect.CLOUDFORMATION, entries)["jwt_issuer_only"]

        assert issuer_only(ListValue(())) is True
        assert issuer_only(ListValue((), self.HOLE)) == UNKNOWN
        # An entry that could not be read may be one a condition removes
        assert issuer_only(ListValue((self.HOLE,))) == UNKNOWN
        assert issuer_only(ListValue((text_scalar("tools"),), self.HOLE)) is False

        deny = MapValue((("Effect", text_scalar("Deny")), ("Principal", text_scalar("*"))))

        def anyone(statements: ListValue) -> Any:
            document = MapValue((("Statement", statements),))
            found = self.facts(Kind.RESOURCE_POLICY, Dialect.CLOUDFORMATION, {"Policy": document})
            return found["allows_any_principal"]

        assert anyone(ListValue((deny,))) is False
        assert anyone(ListValue((deny,), self.HOLE)) == UNKNOWN

    def test_a_reference_through_a_block_list_that_may_hold_more(self) -> None:
        read = NodeAttribute("aws_bedrockagentcore_policy_engine.orders", "policy_engine_arn")
        arn = Scalar((Unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (read,)),))
        block = MapValue((("arn", arn), ("mode", text_scalar("ENFORCE"))))

        def engine(blocks: ListValue) -> dict[str, Any]:
            entries = {"policy_engine_configuration": blocks}
            return self.facts(Kind.GATEWAY, Dialect.TERRAFORM, entries)

        assert engine(ListValue((block,)))["policy_engine"] == read.address
        assert engine(ListValue((block,)))["policy_engine_mode"] == "enforce"
        assert engine(ListValue((block,), self.HOLE))["policy_engine"] == UNKNOWN
        assert engine(ListValue((block,), self.HOLE))["policy_engine_mode"] == UNKNOWN

    def test_blocks_of_a_plan_that_may_be_more_or_are_known_after_apply(self) -> None:
        everything = text_scalar("permit(principal, action, resource);")
        cedar = MapValue((("cedar", ListValue((MapValue((("statement", everything),)),))),))
        assigned = Scalar((Unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN),))

        def policy(definition: Any) -> Any:
            found = self.facts(Kind.POLICY, Dialect.TERRAFORM, {"definition": definition})
            return found["permits_everything"]

        assert policy(ListValue((cedar,))) is True
        assert policy(ListValue((cedar,), self.HOLE)) == UNKNOWN

        def gateway(authorizers: Any) -> dict[str, Any]:
            entries = {
                "authorizer_type": text_scalar("CUSTOM_JWT"),
                "authorizer_configuration": authorizers,
            }
            return self.facts(Kind.GATEWAY, Dialect.TERRAFORM, entries)

        issuer = MapValue((("custom_jwt_authorizer", ListValue((MapValue(()),))),))
        assert gateway(ListValue((issuer,)))["jwt_issuer_only"] is True
        assert gateway(ListValue((issuer,), self.HOLE))["jwt_issuer_only"] == UNKNOWN

        # A block that is known after apply as a whole may be no block at all: only the
        # facts that ask "is it set" of an argument take an assigned expression for a value
        def target(server: Any) -> Any:
            mcp = MapValue((("mcp_server", server),))
            configuration = ListValue((MapValue((("mcp", ListValue((mcp,))),)),))
            entries = {"target_configuration": configuration}
            return self.facts(Kind.GATEWAY_TARGET, Dialect.TERRAFORM, entries)["target_kind"]

        assert target(ListValue((MapValue((("endpoint", text_scalar("https://x")),)),))) == (
            "mcp_server"
        )
        assert target(assigned) == UNKNOWN
        runtime = {"authorizer_configuration": assigned}
        found = self.facts(Kind.RUNTIME, Dialect.TERRAFORM, runtime)
        assert found["inbound_auth"] == UNKNOWN and found["jwt_issuer_only"] == UNKNOWN

    def test_a_named_value_the_fact_cannot_hold_is_unknown_when_it_is_stored(self) -> None:
        (plan,) = (
            plan
            for plan in normalize._PLANS[(Dialect.CLOUDFORMATION, Kind.GATEWAY)]
            if plan.fact.name == "inbound_auth"
        )

        assert normalize._stored(plan.fact, "none") == "none"
        assert normalize._stored(plan.fact, "") == UNKNOWN
        assert normalize._stored(plan.fact, "mutual_tls") == UNKNOWN
        assert normalize._stored(tc_facts.fact("debug_exceptions"), "yes") == UNKNOWN
        assert normalize._stored(tc_facts.fact("execution_role"), "") == UNKNOWN

    def test_a_reference_with_a_part_that_could_not_be_read(self) -> None:
        role = NodeAttribute("Role", "Arn")
        other = NodeAttribute("OtherRole", "Arn")

        def execution_role(value: Any) -> Any:
            found = self.facts(Kind.RUNTIME, Dialect.CLOUDFORMATION, {"RoleArn": value})
            return found["execution_role"]

        assert execution_role(Scalar((role,))) == "Role"
        assert execution_role(Choice((Scalar((role,)), None))) == "Role"
        assert execution_role(Choice((Scalar((role,)), Scalar((other,))))) == UNKNOWN
        # One branch could not be read: it may name another role
        assert execution_role(Choice((Scalar((role,)), self.HOLE))) == UNKNOWN
        assert execution_role(Scalar((role, Unknown(UnknownReason.TRANSFORM)))) == UNKNOWN
        assert execution_role(Scalar((role, Unknown(UnknownReason.PARAMETER, "Suffix")))) == "Role"


# -- The facts with a rule of their own ----------------------------------------------------


class TestJwtIssuerOnly:
    JWT = {"DiscoveryUrl": "https://login.example.com/.well-known/openid-configuration"}

    def gateway(self, authorizer: Any, auth: Any = "CUSTOM_JWT") -> Any:
        properties = {"AuthorizerType": auth, "AuthorizerConfiguration": authorizer}
        return cfn(Kind.GATEWAY, properties)["jwt_issuer_only"]

    def test_a_jwt_authorizer_with_the_issuer_alone_accepts_every_token(self) -> None:
        assert self.gateway({"CustomJWTAuthorizer": self.JWT}) is True
        empty = {**self.JWT, "AllowedAudience": [], "AllowedClients": NO_VALUE}
        assert self.gateway({"CustomJWTAuthorizer": empty}) is True
        assert cfn(Kind.RUNTIME, {"AuthorizerConfiguration": {"CustomJWTAuthorizer": self.JWT}})[
            "jwt_issuer_only"
        ]

    @pytest.mark.parametrize(
        "restriction",
        [
            {"AllowedAudience": ["tools"]},
            {"AllowedClients": ["agents"]},
            {"AllowedScopes": ["orders:read"]},
            {"CustomClaims": [{"InboundTokenClaimName": "team"}]},
            {"AllowedAudience": [PARAM]},
        ],
    )
    def test_one_restriction_is_enough(self, restriction: dict[str, Any]) -> None:
        assert self.gateway({"CustomJWTAuthorizer": {**self.JWT, **restriction}}) is False

    def test_a_restriction_stands_whatever_the_authorizer_type_is(self) -> None:
        restricted = {"CustomJWTAuthorizer": {**self.JWT, "AllowedClients": ["agents"]}}

        assert self.gateway(restricted, PARAM) is False

    def test_no_jwt_authorizer_is_not_an_issuer_only_authorizer(self) -> None:
        for auth in ("AWS_IAM", "NONE", "AUTHENTICATE_ONLY"):
            assert cfn(Kind.GATEWAY, {"AuthorizerType": auth})["jwt_issuer_only"] is False
        assert cfn(Kind.RUNTIME, {})["jwt_issuer_only"] is False

    @pytest.mark.parametrize(
        "restriction",
        [
            {"AllowedAudience": {"Ref": "ListParam"}},
            {"AllowedClients": condition(["agents"], NO_VALUE)},
            {"AllowedScopes": condition(["a"], [])},
        ],
    )
    def test_a_restriction_that_may_be_empty_is_unknown(self, restriction: dict[str, Any]) -> None:
        assert self.gateway({"CustomJWTAuthorizer": {**self.JWT, **restriction}}) == UNKNOWN

    def test_an_unknown_authorizer_type_is_unknown(self) -> None:
        assert self.gateway({"CustomJWTAuthorizer": self.JWT}, PARAM) == UNKNOWN
        assert self.gateway(PARAM) == UNKNOWN

    def test_the_blocks_of_a_plan(self) -> None:
        def planned(**arguments: Any) -> Any:
            authorizer = {"discovery_url": "https://login.example.com", **arguments}
            values = {
                "authorizer_type": "CUSTOM_JWT",
                "authorizer_configuration": [{"custom_jwt_authorizer": [authorizer]}],
            }
            return tf(Kind.GATEWAY, values)["jwt_issuer_only"]

        assert planned(allowed_audience=None, custom_claim=[]) is True
        assert planned(allowed_clients=["agents"]) is False
        assert planned(custom_claim=[{"inbound_token_claim_name": "team"}]) is False
        assert planned(allowed_workload_configuration=[{"workload_identity_ids": ["a"]}]) is False


class TestLiteralSecretInTheEnvironment:
    SECRET = "0c4e7a9d2b5f8e1a3c6d9f2b4e7a0c5d"

    def runtime(self, variables: Any) -> Any:
        return cfn(Kind.RUNTIME, {"EnvironmentVariables": variables})["has_literal_secret_env"]

    def test_a_literal_credential_is_found_by_its_shape(self) -> None:
        assert self.runtime({"PAYMENTS_API_KEY": self.SECRET, "LOG_LEVEL": "info"}) is True
        assert self.runtime({"GITHUB_TOKEN": "ghp_" + "a1B2" * 9}) is True
        planned = {"environment_variables": {"PAYMENTS_API_KEY": self.SECRET}}
        assert tf(Kind.RUNTIME, planned)["has_literal_secret_env"] is True
        assert cfn(Kind.HARNESS, {"EnvironmentVariables": {"DB_PASSWORD": self.SECRET}})[
            "has_literal_secret_env"
        ]

    @pytest.mark.parametrize(
        "variables",
        [
            {},
            {"LOG_LEVEL": "info", "REGION": "us-east-1"},
            # What the detector takes for a placeholder
            {"PAYMENTS_API_KEY": "${PAYMENTS_API_KEY}"},
            {"PAYMENTS_API_KEY": "<your key here>"},
            # The name of a variable alone says nothing: the ARN, the name and the URL
            # of a secret are literals that are no credential
            {
                "SECRET_ARN": "arn:aws:secretsmanager:us-east-1:123456789012:secret:ledger-AbCdEf",
                "OAUTH_TOKEN_URL": "https://login.example.com/oauth2/token",
                "AUTH_MODE": "cognito-jwt",
                "MAX_OUTPUT_TOKENS": 16000000,
            },
        ],
        ids=lambda variables: json.dumps(variables)[:50],
    )
    def test_every_value_is_a_literal_and_none_is_a_credential(
        self, variables: dict[str, Any]
    ) -> None:
        assert self.runtime(variables) is False

    @pytest.mark.parametrize(
        "variables",
        [
            # A reference, a parameter and a dynamic reference are values the input does
            # not state: what they resolve to is not in the template
            {"PAYMENTS_API_KEY": {"Ref": "Key"}},
            {"PAYMENTS_API_KEY": PARAM},
            {"PAYMENTS_API_KEY": "{{resolve:secretsmanager:payments:SecretString:key}}"},
            {"LOG_LEVEL": "info", "LEDGER_SECRET_ARN": {"Ref": "Key"}},
        ],
        ids=lambda variables: json.dumps(variables)[:50],
    )
    def test_a_value_the_input_does_not_state_is_unknown_and_never_false(
        self, variables: dict[str, Any]
    ) -> None:
        assert self.runtime(variables) == UNKNOWN
        # ... and a literal credential beside it is found all the same
        assert self.runtime({**variables, "API_TOKEN": self.SECRET}) is True

    def test_no_environment_at_all(self) -> None:
        assert cfn(Kind.RUNTIME, {})["has_literal_secret_env"] is False
        assert self.runtime(NO_VALUE) is False

    @pytest.mark.parametrize(
        "variables",
        [
            PARAM,
            # A credential in one branch, no environment in the other
            condition({"PAYMENTS_API_KEY": "0c4e7a9d2b5f8e1a3c6d9f2b4e7a0c5d"}, NO_VALUE),
            # The literal is there under a condition only
            {"PAYMENTS_API_KEY": condition("0c4e7a9d2b5f8e1a3c6d9f2b4e7a0c5d", NO_VALUE)},
            "PAYMENTS_API_KEY=0c4e7a9d2b5f8e1a3c6d9f2b4e7a0c5d",
            ["PAYMENTS_API_KEY"],
        ],
        ids=lambda variables: json.dumps(variables)[:50],
    )
    def test_an_environment_that_cannot_be_read_as_a_whole_is_unknown(self, variables: Any) -> None:
        assert self.runtime(variables) == UNKNOWN

    def test_a_condition_that_decides_nothing_about_a_credential_changes_nothing(self) -> None:
        assert self.runtime({"LOG_LEVEL": condition("info", "debug")}) is False
        assert self.runtime({"LOG_LEVEL": condition("info", NO_VALUE)}) is False
        # ... while one between a literal and a value the input does not state decides it
        assert self.runtime({"LOG_LEVEL": condition("info", PARAM)}) == UNKNOWN
        assert self.runtime(condition({"LOG_LEVEL": "info"}, NO_VALUE)) is False
        both = condition({"A_TOKEN": self.SECRET}, {"B_TOKEN": self.SECRET, "LOG_LEVEL": "info"})
        assert self.runtime(both) is True

    def test_a_variable_of_a_plan_that_is_known_after_apply_is_not_stated(self) -> None:
        """As the ledger agent of the jwt_runtime fixture: the ARN of a secret."""
        values = {"environment_variables": {"LOG_LEVEL": "info"}}
        marks = {"environment_variables": {"LEDGER_SECRET_ARN": True}}
        assigned = {"environment_variables": reads("aws_kms_key.key.arn")}

        # Whether the configuration assigns it or not, the plan does not state its value
        assert tf(Kind.RUNTIME, values, marks, assigned)["has_literal_secret_env"] == UNKNOWN
        assert tf(Kind.RUNTIME, values, marks)["has_literal_secret_env"] == UNKNOWN
        secret = {"environment_variables": {"API_TOKEN": self.SECRET}}
        assert tf(Kind.RUNTIME, secret, marks)["has_literal_secret_env"] is True

    def test_an_entry_that_is_no_text_and_no_reference_says_nothing(self) -> None:
        assert self.runtime({"LOG_LEVEL": ["info"]}) == UNKNOWN
        assert self.runtime({"LOG_LEVEL": {"Ref": "NothingOfThatName"}}) == UNKNOWN
        assert self.runtime({"LOG_LEVEL": ["info"], "API_TOKEN": self.SECRET}) is True
        body = {"environment_variables": {"SECRET_ARN": "${aws_secretsmanager_secret.s.arn}"}}
        assert hcl(Kind.RUNTIME, body)["has_literal_secret_env"] == UNKNOWN
        body["environment_variables"]["API_TOKEN"] = self.SECRET
        assert hcl(Kind.RUNTIME, body)["has_literal_secret_env"] is True


class TestCedarStatement:
    @pytest.mark.parametrize(
        "text",
        [
            "permit(principal, action, resource);",
            "permit ( principal , action , resource ) ;",
            'permit(principal, action, resource == AgentCore::Gateway::"arn:aws:x");',
            "permit(principal, action, resource is AgentCore::Gateway);",
            '@id("everything")\npermit(principal, action, resource);',
            "@advice permit(principal, action, resource);",
            "// lets everyone in\npermit(principal, action, resource); // really",
            'forbid(principal, action == Action::"delete", resource) unless { context.mfa };\n'
            "permit(principal, action, resource);",
            'permit(principal, action in [A::"x;y", A::"z"], resource); permit(principal,action,'
            "resource);",
            # A forbid that names some calls leaves every other call to the permit (the
            # rule: "that no forbid names")
            'permit(principal, action, resource); forbid(principal == User::"x", action, '
            "resource);",
            # A forbid on other resources than the permit's takes nothing of it back
            'permit(principal, action, resource); forbid(principal, action, resource == G::"a");',
            'permit(principal, action, resource == G::"a"); forbid(principal, action, '
            'resource == G::"b");',
            # A clause on one permit does not undo another that has none
            "permit(principal, action, resource) when { false }; permit(principal, action, "
            "resource);",
            'permit(principal ==User::"a", action, resource); permit(principal,action,resource);',
        ],
    )
    def test_a_permit_for_every_principal_and_action_without_a_clause(self, text: str) -> None:
        assert cedar_permits_everything(text) == tc_facts.TRUE

    @pytest.mark.parametrize(
        "text",
        [
            "forbid(principal, action, resource);",
            "permit(principal is AgentCore::OAuthUser, action, resource);",
            'permit(principal == User::"alice", action, resource);',
            'permit(principal, action == Action::"read", resource);',
            'permit(principal, action in [Action::"read", Action::"list"], resource);',
            "// permit(principal, action, resource);\nforbid(principal, action, resource);",
            'forbid(principal, action, resource) when { context.s == "permit(principal, action, '
            'resource);" };',
            # Review A, F5: a forbid of every call without a clause takes the permit back
            "permit(principal, action, resource); forbid(principal, action, resource);",
            "forbid(principal, action, resource);\npermit(principal, action, resource);",
            'permit(principal, action, resource == G::"a"); forbid(principal, action, '
            'resource == G::"a");',
            'permit(principal, action, resource == G::"a"); forbid(principal,action,resource);',
            "permit(principal, action, resource) when { true }; forbid(principal, action, "
            "resource);",
        ],
    )
    def test_policies_that_are_recognized_and_permit_less(self, text: str) -> None:
        assert cedar_permits_everything(text) == tc_facts.FALSE

    @pytest.mark.parametrize(
        "text",
        [
            # Review A, F5: the clause decides, and it is not evaluated
            "permit(principal, action, resource) when { true };",
            "permit(principal, action, resource) unless { false };",
            'permit(principal, action, resource) when { principal.hasTag("scope") } unless '
            "{ context.x };",
            'permit(principal, action, resource == G::"a") when { context.y };\n'
            'forbid(principal, action, resource == G::"b");',
        ],
    )
    def test_a_permit_for_everything_under_a_clause_is_unknown(self, text: str) -> None:
        assert cedar_permits_everything(text) == UNKNOWN

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "   \n",
            "// nothing but a comment",
            "permit(principal, action, resource)",
            "permit(principal, action, resource); trailing",
            "permit(principal, action);",
            "permit(principal, action, resource, context);",
            "permit(action, principal, resource);",
            "allow(principal, action, resource);",
            "Permit(principal, action, resource);",
            "permit(principals, action, resource);",
            "permit(?principal, action, resource);",
            "permit(principal, action, resource) if { true };",
            "permit(principal, action, resource) when true;",
            'permit(principal, action, resource) when { "unterminated };',
            "permit(principal, action, resource) when { ( };",
            "permit(principal, action, resource));",
            # Cedar has no block comments, and a scope part holds an operator after its word
            "permit(principal /*c*/, action, resource);",
            "permit(principal anything, action, resource);",
            'permit(principal, action is Action::"x", resource);',
            "permit(principal, action, resource) ; permit(principal ~ x, action, resource);",
            "@ permit(principal, action, resource);",
            # Not recognized, beside a policy that is: the text may be more than Cedar
            "rule x { }; permit(principal, action, resource);",
            "permit(principal, action, resource); something(else);",
        ],
    )
    def test_text_that_is_not_recognized_is_unknown(self, text: str) -> None:
        assert cedar_permits_everything(text) == UNKNOWN

    # Review G, M17: the resource of a forbid is the permit's when the two differ only in
    # white space and comments between tokens
    @pytest.mark.parametrize(
        "forbidden",
        [
            'resource==R::"a"',
            'resource == R::"a"',
            'resource\n==\nR::"a"',
            'resource\t==\tR::"a"',
            'resource == R :: "a"',
            'resource \r\n == R\t::\n"a"',
            'resource // the one\n== R::"a"',
            'resource == // the one\nR::"a"',
        ],
    )
    def test_a_forbid_of_the_same_resource_in_other_white_space_takes_it_back(
        self, forbidden: str
    ) -> None:
        permit = 'permit(principal, action, resource == R::"a");'
        text = f"{permit} forbid(principal, action, {forbidden});"

        assert cedar_permits_everything(text) == tc_facts.FALSE
        assert cedar_permits_everything(f"{text}\n{permit}") == tc_facts.FALSE

    @pytest.mark.parametrize(
        ("permitted", "forbidden"),
        [
            # White space inside a string is part of the entity's name
            ('R::"a b"', 'R::"ab"'),
            ('R::"ab"', 'R::"a b"'),
            ('R::"a\tb"', 'R::"a b"'),
            ('R::"a"', 'R::" a"'),
        ],
    )
    def test_white_space_inside_a_string_names_another_resource(
        self, permitted: str, forbidden: str
    ) -> None:
        text = (
            f"permit(principal, action, resource == {permitted}); "
            f"forbid(principal, action, resource == {forbidden});"
        )

        assert cedar_permits_everything(text) == tc_facts.TRUE

    def test_a_long_statement_is_read_in_linear_time(self) -> None:
        many = 'forbid(principal, action, resource) when { context.a == "b" };\n' * 20_000

        assert cedar_permits_everything(many) == tc_facts.FALSE
        # Each of them may take the permit back, under a clause that is not evaluated
        assert cedar_permits_everything(many + "permit(principal, action, resource);") == UNKNOWN
        narrow = many.replace("(principal,", '(principal == U::"x",')
        assert cedar_permits_everything(narrow + "permit(principal, action, resource);") == "true"
        assert cedar_permits_everything("permit(" * 50_000) == UNKNOWN
        assert cedar_permits_everything("@" * 50_000) == UNKNOWN
        assert cedar_permits_everything(
            'permit(principal, action, resource) when { "' + "\\" * 9
        ) == (UNKNOWN)


class TestPermitsEverything:
    ALL = "permit(principal, action, resource);"
    SOME = 'permit(principal, action == Action::"read", resource);'

    def policy(self, definition: Any) -> Any:
        return cfn(Kind.POLICY, {"Definition": definition})["permits_everything"]

    def test_the_statement_of_the_definition_that_is_set_is_read(self) -> None:
        assert self.policy({"Cedar": {"Statement": self.ALL}}) is True
        assert self.policy({"Cedar": {"Statement": self.SOME}}) is False
        assert self.policy({"Policy": {"Statement": self.ALL}}) is True
        assert self.policy({"Policy": {"Statement": self.SOME}}) is False
        assert self.policy({"Policy": {"Statement": f"extension x; {self.ALL}"}}) == UNKNOWN

    def test_a_statement_that_is_not_literal_text_is_unknown(self) -> None:
        joined = {"Fn::Join": ["", ['permit(principal, action, resource == G::"', PARAM, '");']]}
        gateway = {"Fn::Sub": 'permit(principal, action, resource == G::"${Key.Arn}");'}

        assert self.policy({"Cedar": {"Statement": PARAM}}) == UNKNOWN
        assert self.policy({"Cedar": {"Statement": joined}}) == UNKNOWN
        # Known limit: a reference inside the statement makes it unknown, also where the
        # policy would permit everything whatever the reference holds
        assert self.policy({"Cedar": {"Statement": gateway}}) == UNKNOWN
        assert self.policy({"Cedar": {"Statement": condition(self.ALL, self.SOME)}}) == UNKNOWN
        assert self.policy({"Cedar": {"Statement": ["permit"]}}) == UNKNOWN

    def test_a_join_of_literals_is_literal_text(self) -> None:
        joined = {"Fn::Join": ["", ["permit(principal, ", "action, resource);"]]}

        assert self.policy({"Cedar": {"Statement": joined}}) is True

    def test_no_statement_is_unknown(self) -> None:
        for definition in ({}, {"Cedar": {}}, NO_VALUE, PARAM):
            assert self.policy(definition) == UNKNOWN

    def test_two_definitions_must_agree(self) -> None:
        both = {"Cedar": {"Statement": self.ALL}, "Policy": {"Statement": self.ALL}}
        differ = {"Cedar": {"Statement": self.ALL}, "Policy": {"Statement": self.SOME}}

        assert self.policy(both) is True
        assert self.policy(differ) == UNKNOWN

    def test_the_statement_of_a_plan(self) -> None:
        def planned(statement: Any, unknown: Any = None) -> Any:
            values = {"definition": [{"cedar": [statement]}]}
            return tf(Kind.POLICY, values, unknown)["permits_everything"]

        assert planned({"statement": self.ALL}) is True
        assert planned({"statement": self.SOME}) is False
        marks = {"definition": [{"cedar": [{"statement": True}]}]}
        assert planned({}, marks) == UNKNOWN


class TestAllowsAnyPrincipal:
    @staticmethod
    def statement(**elements: Any) -> dict[str, Any]:
        return {
            "Effect": "Allow",
            "Action": "bedrock-agentcore:InvokeAgentRuntime",
            "Resource": "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*",
            **elements,
        }

    def answer(self, *statements: Any, text: bool = True) -> Any:
        document: Any = {"Version": "2012-10-17", "Statement": list(statements)}
        policy = json.dumps(document) if text else document
        return cfn(Kind.RESOURCE_POLICY, {"Policy": policy})["allows_any_principal"]

    @pytest.mark.parametrize("principal", ["*", {"AWS": "*"}, {"AWS": ["*"]}])
    @pytest.mark.parametrize("text", [True, False])
    def test_an_allow_for_everyone_without_a_condition(self, principal: Any, text: bool) -> None:
        """The schema makes the document JSON text; written as an object it reads the same."""
        assert self.answer(self.statement(Principal=principal), text=text) is True

    def test_one_such_statement_among_others_is_enough(self) -> None:
        account = {"AWS": "arn:aws:iam::123456789012:root"}
        named = self.statement(Principal=account)
        denied = self.statement(Effect="Deny", Principal="*")

        assert self.answer(named, denied, self.statement(Principal="*")) is True
        assert self.answer(self.statement(Principal={"AWS": [account["AWS"], "*"]})) is True
        assert self.answer(self.statement(Principal="*", Effect="allow")) is True
        assert self.answer(self.statement(Principal="*", Condition={})) is True

    def test_a_document_as_a_single_statement(self) -> None:
        document = {"Version": "2012-10-17", "Statement": self.statement(Principal="*")}
        properties = {"Policy": json.dumps(document)}

        assert cfn(Kind.RESOURCE_POLICY, properties)["allows_any_principal"] is True

    def test_no_allow_names_everyone(self) -> None:
        account = {"AWS": "arn:aws:iam::123456789012:root"}
        service = {"Service": "bedrock-agentcore.amazonaws.com"}

        assert self.answer(self.statement(Principal=account)) is False
        assert self.answer(
            self.statement(Principal=account), self.statement(Principal=service)
        ) is (False)
        assert self.answer(self.statement(Effect="Deny", Principal="*")) is False
        assert self.answer(self.statement(Effect="DENY", Principal={"AWS": "*"})) is False

    @pytest.mark.parametrize(
        "elements",
        [
            # Whether a condition narrows the caller is not judged
            {"Principal": "*", "Condition": {"StringEquals": {"aws:SourceVpc": "vpc-1a2b3c4d"}}},
            {"Principal": {"AWS": "*"}, "Condition": {"Bool": {"aws:SecureTransport": "true"}}},
            {"NotPrincipal": {"AWS": "arn:aws:iam::123456789012:root"}},
            {"Principal": "*", "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:root"}},
            {},
            {"Principal": {"Service": "*"}},
            {"Principal": {}},
            {"Principal": "arn:aws:iam::123456789012:root"},
            {"Principal": "*", "Effect": "Permit"},
            {"principal": "*"},
        ],
        ids=lambda elements: json.dumps(elements)[:60],
    )
    def test_what_is_not_judged_is_unknown(self, elements: dict[str, Any]) -> None:
        assert self.answer(self.statement(**elements)) == UNKNOWN

    def test_a_statement_that_cannot_be_read_is_unknown_unless_another_allows_everyone(
        self,
    ) -> None:
        account = self.statement(Principal={"AWS": "arn:aws:iam::123456789012:root"})
        open_ = self.statement(Principal="*")
        hidden = self.statement(Principal=PARAM)

        assert self.answer(account, hidden, text=False) == UNKNOWN
        assert self.answer(open_, hidden, text=False) is True
        assert self.answer(account, "not a statement") == UNKNOWN
        assert self.answer(self.statement(Principal="*", Effect=PARAM), text=False) == UNKNOWN
        assert self.answer(condition(open_, NO_VALUE), text=False) == UNKNOWN
        assert self.answer(self.statement(Principal={"AWS": condition("*", "x")}), text=False) == (
            UNKNOWN
        )

    def test_a_reference_in_a_part_the_fact_does_not_read_changes_nothing(self) -> None:
        """Written as an object, a statement keeps its other elements readable."""
        runtime = {"Fn::GetAtt": ["Key", "Arn"]}

        assert self.answer(self.statement(Principal="*", Resource=runtime), text=False) is True
        assert self.answer(self.statement(Principal={"AWS": "x"}, Resource=PARAM), text=False) is (
            False
        )

    @pytest.mark.parametrize(
        "policy",
        [
            PARAM,
            "",
            "not json",
            "[]",
            "{}",
            '{"Statement": []}',
            {"Fn::Sub": '{"Statement":[{"Effect":"Allow","Principal":"*","Resource":"${Key}"}]}'},
            condition('{"Statement": []}', NO_VALUE),
            NO_VALUE,
            ["a", "list"],
        ],
        ids=lambda policy: json.dumps(policy)[:40],
    )
    def test_a_document_that_is_not_there_or_not_read_is_unknown(self, policy: Any) -> None:
        """JSON text that embeds a reference is not parsed: a known limit."""
        assert cfn(Kind.RESOURCE_POLICY, {"Policy": policy})["allows_any_principal"] == UNKNOWN

    def test_a_document_put_together_from_references_stays_unknown(self) -> None:
        """Review A, F5, kept as it is: what a reference fills in may end the string it
        stands in and add statements, so text around a reference is no document."""
        breaking = '{"Statement":[{"Effect":"Allow","Principal":"*","Resource":"${Key.Arn}"}]}'
        assert cfn(Kind.RESOURCE_POLICY, {"Policy": {"Fn::Sub": breaking}})[
            "allows_any_principal"
        ] == (UNKNOWN)
        planned = tf(
            Kind.RESOURCE_POLICY,
            {},
            {"policy": True},
            {"policy": reads("aws_bedrockagentcore_agent_runtime.agent.agent_runtime_arn")},
        )
        assert planned["allows_any_principal"] == UNKNOWN

    def test_the_document_of_a_plan(self) -> None:
        document = {"Version": "2012-10-17", "Statement": [self.statement(Principal="*")]}

        known = tf(Kind.RESOURCE_POLICY, {"policy": json.dumps(document)})
        after_apply = tf(Kind.RESOURCE_POLICY, {}, {"policy": True}, {"policy": reads()})

        assert known["allows_any_principal"] is True
        assert after_apply["allows_any_principal"] == UNKNOWN


# -- Reference facts -----------------------------------------------------------------------


class TestReferences:
    def role(self, value: Any, **others: Any) -> Any:
        return cfn(Kind.RUNTIME, {"RoleArn": value}, **others)["execution_role"]

    @pytest.mark.parametrize(
        "value",
        [
            {"Ref": "Role"},
            {"Fn::GetAtt": ["Role", "Arn"]},
            {"Fn::GetAtt": "Role.Arn"},
            {"Fn::Sub": "${Role.Arn}"},
            {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${Role}"},
            {"Fn::Join": ["", ["arn:aws:iam::", {"Ref": "AWS::AccountId"}, ":role/", ROLE_ARN]]},
            # The property reads the role in one branch and is not set in the other
            condition(ROLE_ARN, NO_VALUE),
            condition(ROLE_ARN, {"Ref": "Role"}),
        ],
        ids=lambda value: json.dumps(value)[:50],
    )
    def test_the_one_resource_the_property_reads(self, value: Any) -> None:
        assert self.role(value) == "Role"

    @pytest.mark.parametrize(
        "value",
        [
            "arn:aws:iam::123456789012:role/agent",
            PARAM,
            {"Fn::ImportValue": "shared-role-arn"},
            NO_VALUE,
            condition(ROLE_ARN, {"Fn::GetAtt": ["OtherRole", "Arn"]}),
            {"Fn::Sub": "${Role.Arn}${OtherRole.Arn}"},
            # A function that is not followed: the role is read, what comes out is not known
            {"Fn::Select": [0, [ROLE_ARN]]},
            {"Fn::ImportValue": {"Fn::Sub": "${Role}-arn"}},
            {"Ref": "NothingOfThatName"},
            [ROLE_ARN],
        ],
        ids=lambda value: json.dumps(value)[:50],
    )
    def test_none_several_or_an_untold_read_is_unknown(self, value: Any) -> None:
        assert self.role(value) == UNKNOWN

    def test_every_kind_with_a_role_names_it(self) -> None:
        for kind in model.EXECUTION_ROLE_KINDS:
            (reading,) = (
                reading
                for fact, reading in derivation_plan(Dialect.CLOUDFORMATION, kind)
                if fact.name == "execution_role"
            )
            assert cfn(kind, {reading.path: ROLE_ARN})["execution_role"] == "Role", kind

    def test_a_nested_property_and_a_block_of_a_plan(self) -> None:
        function = {"Type": "AWS::Lambda::Function", "Properties": {"Handler": "index.handler"}}
        lambda_arn = {"Fn::GetAtt": ["Function", "Arn"]}
        target = {"TargetConfiguration": {"Mcp": {"Lambda": {"LambdaArn": lambda_arn}}}}

        assert cfn(Kind.GATEWAY_TARGET, target, Function=function)["lambda_function"] == "Function"

        engine = {"aws_bedrockagentcore_policy_engine.orders": {"values": {"name": "orders"}}}
        found = tf(
            Kind.GATEWAY,
            {"policy_engine_configuration": [{"mode": "ENFORCE"}]},
            {"policy_engine_configuration": [{"arn": True}]},
            {
                "policy_engine_configuration": [
                    {"arn": reads("aws_bedrockagentcore_policy_engine.orders.policy_engine_arn")}
                ]
            },
            others=engine,
        )
        assert found["policy_engine"] == "aws_bedrockagentcore_policy_engine.orders"

    def test_what_a_plan_expression_reads(self) -> None:
        def role(*names: str, unknown: bool = True) -> Any:
            marks = {"role_arn": True} if unknown else {}
            values = {} if unknown else {"role_arn": "arn:aws:iam::123456789012:role/agent"}
            return tf(Kind.RUNTIME, values, marks, {"role_arn": reads(*names)})["execution_role"]

        assert role("aws_iam_role.agent.arn") == "aws_iam_role.agent"
        assert role("aws_iam_role.agent.arn", "aws_iam_role.other.arn") == UNKNOWN
        assert role() == UNKNOWN
        # A value the plan knows is text: it names the resource it reads only where the
        # plan states the same text for that attribute, and this role's ARN is known only
        # after apply (tests/test_agentcore/test_normalize_deployed.py)
        assert role("aws_iam_role.agent.arn", unknown=False) == UNKNOWN

    def test_a_reference_fact_never_holds_anything_but_an_address_or_unknown(self) -> None:
        for name in support.NAMES:
            for form, file in support.FORMS.items():
                addresses = {item.address for item in support.parsed(name, file).resources}
                for resource in support.parsed(name, file).resources:
                    stored = support.stored_facts(resource.properties) or {}
                    for key, value in stored.items():
                        if tc_facts.fact(key).type is FactType.REFERENCE:
                            assert value == UNKNOWN or value in addresses, (name, form, key)


# -- The facts that need other resources of the input --------------------------------------


class TestLinkFacts:
    OPEN = json.dumps(
        {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]}
    )
    JWT = {"CustomJWTAuthorizer": {"DiscoveryUrl": "https://login.example.com"}}

    def policy_on(self, attribute: Any, **others: dict[str, Any]) -> dict[str, Any]:
        policy = {
            "Type": "AWS::BedrockAgentCore::ResourcePolicy",
            "Properties": {"ResourceArn": attribute, "Policy": self.OPEN},
        }
        resources = {
            name: {"Type": f"AWS::BedrockAgentCore::{other.pop('Type')}", "Properties": other}
            for name, other in copy.deepcopy(others).items()
        }
        return facts_of(cfn_parse({"OpenPolicy": policy, **resources}), "OpenPolicy")

    def test_the_inbound_auth_of_the_resource_a_policy_is_attached_to(self) -> None:
        arn = {"Fn::GetAtt": ["Agent", "AgentRuntimeArn"]}

        signed = self.policy_on(arn, Agent={"Type": "Runtime"})
        with_jwt = self.policy_on(
            arn, Agent={"Type": "Runtime", "AuthorizerConfiguration": self.JWT}
        )
        untold = self.policy_on(arn, Agent={"Type": "Runtime", "AuthorizerConfiguration": PARAM})

        assert signed["attached_to"] == "Agent"
        assert signed["attached_to_inbound_auth"] == "aws_iam"
        assert with_jwt["attached_to_inbound_auth"] == "custom_jwt"
        assert untold["attached_to_inbound_auth"] == UNKNOWN

    def test_a_gateway_a_memory_and_an_endpoint(self) -> None:
        gateway = {"Fn::GetAtt": ["Tools", "GatewayArn"]}
        memory = {"Fn::GetAtt": ["Notes", "MemoryArn"]}
        endpoint = {"Fn::GetAtt": ["Live", "AgentRuntimeEndpointArn"]}
        runtime_id = {"Fn::GetAtt": ["Agent", "AgentRuntimeId"]}
        live = {"Type": "RuntimeEndpoint", "AgentRuntimeId": runtime_id}
        agent = {"Type": "Runtime", "AuthorizerConfiguration": self.JWT}

        def auth(attribute: Any, **others: Any) -> Any:
            return self.policy_on(attribute, **others)["attached_to_inbound_auth"]

        assert auth(gateway, Tools={"Type": "Gateway", "AuthorizerType": "NONE"}) == "none"
        assert auth(gateway, Tools={"Type": "Gateway", "AuthorizerType": "AWS_IAM"}) == "aws_iam"
        # A memory has no authorizer, so no inbound auth but SigV4
        assert auth(memory, Notes={"Type": "Memory"}) == "aws_iam"
        assert auth(endpoint, Live=live, Agent=agent) == "custom_jwt"
        assert auth(endpoint, Live=live, Agent={"Type": "Runtime"}) == "aws_iam"

    def test_any_other_resource_or_none_is_unknown(self) -> None:
        harness = {"Fn::GetAtt": ["Research", "Arn"]}
        dangling = {"Type": "RuntimeEndpoint", "AgentRuntimeId": "runtime-0123456789"}
        endpoint = {"Fn::GetAtt": ["Live", "AgentRuntimeEndpointArn"]}

        def auth(attribute: Any, **others: Any) -> Any:
            return self.policy_on(attribute, **others)["attached_to_inbound_auth"]

        assert auth(harness, Research={"Type": "Harness"}) == UNKNOWN
        assert auth({"Fn::GetAtt": ["Key", "Arn"]}) == UNKNOWN
        assert auth("arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/agent-0123") == (
            UNKNOWN
        )
        assert auth(PARAM) == UNKNOWN
        assert auth(endpoint, Live=dangling) == UNKNOWN

    def test_the_rule_fires_on_a_policy_open_to_everyone_on_a_signed_runtime_only(self) -> None:
        arn = {"Fn::GetAtt": ["Agent", "AgentRuntimeArn"]}
        policy = {
            "Type": "AWS::BedrockAgentCore::ResourcePolicy",
            "Properties": {"ResourceArn": arn, "Policy": self.OPEN},
        }

        def fired(**runtime: Any) -> set[str]:
            agent = {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": runtime}
            graph = InfraGraph.from_parsed(cfn_parse({"OpenPolicy": policy, "Agent": agent}))
            return {
                threat.rule_id
                for threat in HybridEngine().analyze(graph).threats
                if threat.resource_address == "OpenPolicy"
            }

        assert fired() == {"AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL"}
        # With a JWT authorizer a wildcard principal is what AWS requires
        assert fired(AuthorizerConfiguration=self.JWT) == set()

    def test_the_fact_of_a_plan_follows_the_computed_reference(self) -> None:
        runtime = {"aws_bedrockagentcore_agent_runtime.agent": {"values": {"name": "agent"}}}
        plan = plan_of(
            "aws_bedrockagentcore_resource_policy",
            {"policy": self.OPEN},
            {"resource_arn": True},
            {"resource_arn": reads("aws_bedrockagentcore_agent_runtime.agent.agent_runtime_arn")},
            others=runtime,
        )

        found = facts_of(
            TerraformPlanParser(resolve=True).parse(plan),
            "aws_bedrockagentcore_resource_policy.subject",
        )

        assert found["attached_to"] == "aws_bedrockagentcore_agent_runtime.agent"
        assert found["attached_to_inbound_auth"] == "aws_iam"

    def test_the_hook_leaves_the_fact_out_and_the_pass_adds_it_once(self) -> None:
        cloudformation = model.resource_type(Kind.RESOURCE_POLICY).cloudformation
        alone = normalize.normalize(Dialect.CLOUDFORMATION, cloudformation, {}, None)
        assert "attached_to_inbound_auth" not in support.facts_in(alone.properties)

        resource = ParsedResource("aws_bedrockagentcore_resource_policy", "P", "P", "aws")
        resource.properties = alone.properties
        assert link_facts([resource]) == []
        linked = resource.properties
        assert support.facts_in(linked)["attached_to_inbound_auth"] == UNKNOWN
        assert support.facts_in(alone.properties) != support.facts_in(linked)
        assert link_facts([resource]) == []
        assert resource.properties == linked

    def test_two_resources_with_one_address_name_neither(self) -> None:
        runtime = model.resource_type(Kind.RUNTIME)
        policy = model.resource_type(Kind.RESOURCE_POLICY)
        first = ParsedResource(runtime.terraform, "A", "A", "aws")
        first.properties = with_facts({}, {KIND_FACT: "runtime", "inbound_auth": "aws_iam"})
        second = ParsedResource(runtime.terraform, "A", "A", "aws")
        second.properties = with_facts({}, {KIND_FACT: "runtime", "inbound_auth": "custom_jwt"})
        attached = ParsedResource(policy.terraform, "P", "P", "aws")
        attached.properties = with_facts({}, {KIND_FACT: "resource_policy", "attached_to": "A"})

        link_facts([first, second, attached])

        assert support.facts_in(attached.properties)["attached_to_inbound_auth"] == UNKNOWN

    def test_resources_without_facts_and_with_broken_facts_are_left_alone(self) -> None:
        bucket = ParsedResource("aws_s3_bucket", "B", "B", "aws", {"bucket": "uploads"})
        broken = ParsedResource("aws_bedrockagentcore_gateway", "G", "G", "aws", {TC_KEY: "text"})
        odd = ParsedResource("aws_bedrockagentcore_gateway", "H", "H", "aws", {TC_KEY: {"kind": 7}})
        before = copy.deepcopy([bucket.properties, broken.properties, odd.properties])

        assert link_facts([bucket, broken, odd]) == []
        assert [bucket.properties, broken.properties, odd.properties] == before
        assert link_facts([]) == []


# -- What the hook returns -----------------------------------------------------------------


class TestWhatTheHookReturns:
    def test_the_type_table_gives_both_dialects_one_type(self) -> None:
        for row in model.RESOURCE_TYPES:
            from_template = normalize.normalize(
                Dialect.CLOUDFORMATION, row.cloudformation, {}, None
            )
            from_plan = normalize.normalize(Dialect.TERRAFORM, row.terraform, {}, None)

            assert from_template.resource_type == from_plan.resource_type == row.terraform
            assert support.facts_in(from_template.properties)[KIND_FACT] == row.kind.value
            assert support.facts_in(from_plan.properties)[KIND_FACT] == row.kind.value

    def test_a_template_resource_gets_the_terraform_type_and_not_the_converted_name(self) -> None:
        parsed = cfn_parse(
            {
                "Agent": {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": {}},
                "Code": {"Type": "AWS::BedrockAgentCore::CodeInterpreterCustom", "Properties": {}},
                "Vault": {"Type": "AWS::BedrockAgentCore::OAuth2CredentialProvider"},
            }
        )
        types = {resource.address: resource.resource_type for resource in parsed.resources}

        assert types["Agent"] == "aws_bedrockagentcore_agent_runtime"
        assert types["Code"] == "aws_bedrockagentcore_code_interpreter"
        assert types["Vault"] == "aws_bedrockagentcore_oauth2_credential_provider"
        assert types["Role"] == "aws_iam_role"

    @pytest.mark.parametrize(
        ("dialect", "type_name", "kept"),
        [
            (Dialect.CLOUDFORMATION, "AWS::BedrockAgentCore::PaymentManager", None),
            (Dialect.TERRAFORM, "aws_bedrockagentcore_payment_manager", None),
            # The converted name of a CloudFormation type is no Terraform type
            (Dialect.TERRAFORM, "aws_bedrockagentcore_runtime", None),
        ],
    )
    def test_an_agentcore_type_the_model_does_not_describe_carries_its_kind_alone(
        self, dialect: Dialect, type_name: str, kept: None
    ) -> None:
        properties = {"Name": "x", "RoleArn": "arn"}

        found = normalize.normalize(dialect, type_name, properties, None)

        assert found == Normalized(kept, {**properties, TC_KEY: {KIND_FACT: "other"}})

    def test_an_unlisted_agentcore_type_of_a_template_keeps_its_cloudformation_name(self) -> None:
        """1.0.0 names a type its table does not list after the template, and says so."""
        parsed = cfn_parse({"Pay": {"Type": "AWS::BedrockAgentCore::PaymentManager"}})
        (pay,) = (resource for resource in parsed.resources if resource.address == "Pay")

        assert pay.resource_type == "AWS::BedrockAgentCore::PaymentManager"
        assert support.facts_in(pay.properties) == {KIND_FACT: "other"}
        assert "cfn.unmapped_type" in {diagnostic.code for diagnostic in parsed.diagnostics}

    @pytest.mark.parametrize(
        ("dialect", "type_name"),
        [
            (Dialect.CLOUDFORMATION, "AWS::S3::Bucket"),
            (Dialect.CLOUDFORMATION, "AWS::Bedrock::Agent"),
            (Dialect.CLOUDFORMATION, "aws_bedrockagentcore_gateway"),
            (Dialect.CLOUDFORMATION, ""),
            (Dialect.TERRAFORM, "aws_s3_bucket"),
            (Dialect.TERRAFORM, "aws_bedrockagent_agent"),
            (Dialect.TERRAFORM, "AWS::BedrockAgentCore::Gateway"),
            (Dialect.TERRAFORM, ""),
        ],
    )
    def test_any_other_type_costs_nothing(self, dialect: Dialect, type_name: str) -> None:
        properties = {"BucketName": "uploads"}

        found = normalize.normalize(dialect, type_name, properties, None)

        assert found.resource_type is None
        assert found.properties is properties

    def test_every_fact_of_the_kind_is_written_and_no_other(self) -> None:
        for dialect in Dialect:
            for kind in KINDS:
                found = facts_in(dialect, kind, {})
                assert set(found) == {fact.name for fact in tc_facts.facts_of_kind(kind)}, kind

    def test_what_is_written_reads_back_through_the_typed_model(self) -> None:
        for name in support.NAMES:
            for file in support.FORMS.values():
                for resource in support.parsed(name, file).resources:
                    stored_facts = support.stored_facts(resource.properties)
                    if stored_facts is None or KIND_FACT not in stored_facts:
                        continue
                    typed = model.resource_from_facts(stored_facts)
                    assert typed is not None
                    assert typed.to_facts() == stored_facts, resource.address

    def test_the_properties_a_parser_passes_in_are_never_changed(self) -> None:
        for name in support.NAMES:
            template_before = support.loaded(name, "template.json")
            template_after = copy.deepcopy(template_before)
            CloudFormationParser(resolve=True).parse(template_after)
            assert template_after == template_before, name

            plan_before = support.loaded(name, "plan.json")
            plan_after = copy.deepcopy(plan_before)
            TerraformPlanParser(resolve=True).parse(plan_after)
            assert plan_after == plan_before, name

    def test_the_facts_are_on_a_copy_and_the_properties_are_shared(self) -> None:
        nested = {"NetworkMode": "PUBLIC"}
        properties = {"NetworkConfiguration": nested}
        cloudformation = model.resource_type(Kind.RUNTIME).cloudformation

        found = normalize.normalize(Dialect.CLOUDFORMATION, cloudformation, properties, None)

        assert properties == {"NetworkConfiguration": {"NetworkMode": "PUBLIC"}}
        assert found.properties is not properties
        assert found.properties["NetworkConfiguration"] is nested
        assert support.facts_in(found.properties)["network_mode"] == "public"


class TestTheReasonsAValueIsUnknownFor:
    """How the normalizer reads each reason of ``threatcode.ir.resolved``; a new reason
    has to be put in one of the three groups here before this test passes again."""

    # A value is certainly there: CloudFormation fills it in when it deploys
    SET = {
        UnknownReason.PARAMETER,
        UnknownReason.IMPORT_VALUE,
        UnknownReason.FIND_IN_MAP,
        UnknownReason.DYNAMIC_REFERENCE,
        UnknownReason.UNSUPPORTED_INTRINSIC,
    }
    # The configuration assigns an expression whose value is known after apply
    ASSIGNED = {UnknownReason.EXPRESSION_NOT_IN_PLAN, UnknownReason.WRITE_ONLY}
    # Whether anything is set is not shown: among them a value the provider computes
    # on its own, and what a dynamic block may have generated
    UNDETERMINED = {
        UnknownReason.MALFORMED_INTRINSIC,
        UnknownReason.NOT_DOCUMENTED,
        UnknownReason.MALFORMED_INPUT,
        UnknownReason.UNDEFINED_REFERENCE,
        UnknownReason.TRANSFORM,
        UnknownReason.CONDITION,
        UnknownReason.COMPUTED,
        UnknownReason.NO_UNKNOWN_MARKS,
        UnknownReason.LOCAL_VALUE,
        UnknownReason.REFERENCE_CHAIN,
        UnknownReason.DYNAMIC_BLOCK,
        UnknownReason.HCL_NOT_EVALUATED,
        UnknownReason.MALFORMED_POLICY,
        UnknownReason.TOO_MANY_ALTERNATIVES,
        UnknownReason.TOO_DEEP,
        UnknownReason.BUDGET,
        # A read of the account did not return it: whether anything is set is unknown
        UnknownReason.NOT_COLLECTED,
    }

    def test_every_reason_is_in_exactly_one_group(self) -> None:
        assert self.SET | self.ASSIGNED | self.UNDETERMINED == set(UnknownReason)
        assert not self.SET & self.ASSIGNED
        assert not (self.SET | self.ASSIGNED) & self.UNDETERMINED

    @pytest.mark.parametrize("reason", sorted(UnknownReason, key=lambda reason: reason.value))
    def test_a_role_property_that_is_unknown_for_the_reason(self, reason: UnknownReason) -> None:
        """has_execution_role of a code interpreter: set, assigned, or not shown."""
        row = model.resource_type(Kind.CODE_INTERPRETER)
        value = Unknowns("subject").scalar(reason)
        for dialect, type_name, name in (
            (Dialect.CLOUDFORMATION, row.cloudformation, "ExecutionRoleArn"),
            (Dialect.TERRAFORM, row.terraform, "execution_role_arn"),
        ):
            resolved = MapValue(((name, value),))
            found = support.facts_in(
                normalize.normalize(dialect, type_name, {}, resolved).properties
            )
            assigned = reason in self.ASSIGNED and dialect is Dialect.TERRAFORM
            expected: bool | str = True if reason in self.SET or assigned else UNKNOWN
            assert found["has_execution_role"] == expected, (dialect, reason)


class TestFactsTheInputWrites:
    """``_tc`` is reserved: a template cannot state its own facts to silence a rule."""

    FORGED = {"kind": "memory", "inbound_auth": "aws_iam", "uses_customer_managed_key": True}

    def test_a_template_cannot_state_its_facts(self) -> None:
        found = cfn(Kind.GATEWAY, {"AuthorizerType": "NONE", TC_KEY: self.FORGED})

        assert found["kind"] == "gateway"
        assert found["inbound_auth"] == "none"
        assert found["uses_customer_managed_key"] is False

    def test_a_plan_cannot_state_its_facts(self) -> None:
        found = tf(Kind.GATEWAY, {"authorizer_type": "NONE", TC_KEY: self.FORGED})

        assert found["kind"] == "gateway"
        assert found["inbound_auth"] == "none"
        assert found["uses_customer_managed_key"] is False

    def test_a_raw_file_cannot_state_its_facts(self) -> None:
        found = hcl(Kind.GATEWAY, {"authorizer_type": "NONE", TC_KEY: self.FORGED})

        assert found["kind"] == "gateway"
        assert found["inbound_auth"] == "none"

    def test_facts_on_any_other_resource_are_dropped_in_all_three_parsers(self) -> None:
        forged = {"kind": "gateway", "is_agentcore_execution_role": False}
        bucket = {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "b", TC_KEY: forged}}
        planned = plan_of("aws_s3_bucket", {"bucket": "b", TC_KEY: forged})
        raw = {"resource": [{"aws_s3_bucket": {"subject": {"bucket": "b", TC_KEY: forged}}}]}

        from_template = cfn_parse({"Bucket": bucket}).resources
        from_plan = TerraformPlanParser(resolve=True).parse(planned).resources
        from_file = TerraformHCLParser(resolve=True).parse(raw).resources

        for resources in (from_template, from_plan, from_file):
            (found,) = (item for item in resources if item.resource_type == "aws_s3_bucket")
            assert TC_KEY not in found.properties
            # 1.0.0 keeps a template's raw properties under _cfn, as the template wrote them
            kept = {key: value for key, value in found.properties.items() if key != RAW_KEY}
            assert kept == {"bucket": "b"}

    def test_nothing_resolved_or_read_from_a_planted_key_is_kept_in_any_parser(self) -> None:
        """Review A, F4: a planted ``_tc`` left its values in ``resolved`` and its reads in
        ``references``, where every consumer but the rule matcher looks."""
        planted = {"x": {"Fn::GetAtt": ["Role", "Arn"]}, "kind": {"Ref": "Role"}}
        role = {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": TRUST}}
        template_resources = {
            "Role": role,
            "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {TC_KEY: planted}},
            "Gateway": {
                "Type": model.resource_type(Kind.GATEWAY).cloudformation,
                "Properties": {"AuthorizerType": "NONE", TC_KEY: planted},
            },
        }
        document = "data.aws_iam_policy_document.doc"
        statement = [{"actions": ["s3:GetObject"], "resources": [None]}]
        plan = plan_of(
            "aws_s3_bucket",
            {"bucket": "b"},
            {TC_KEY: True},
            {TC_KEY: reads(f"{document}.json")},
            others={"aws_iam_role.r": {"values": {"name": "r"}}},
        )
        plan["planned_values"]["root_module"]["resources"].append(
            {
                "address": document,
                "mode": "data",
                "type": "aws_iam_policy_document",
                "name": "doc",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "values": {"statement": statement},
            }
        )
        plan["configuration"]["root_module"]["resources"].append(
            {
                "address": document,
                "mode": "data",
                "type": "aws_iam_policy_document",
                "name": "doc",
                "provider_config_key": "aws",
                "expressions": {"statement": [{"resources": reads("aws_iam_role.r.arn")}]},
            }
        )
        plan["resource_changes"].append(
            {
                "address": document,
                "mode": "data",
                "type": "aws_iam_policy_document",
                "name": "doc",
                "change": {
                    "actions": ["read"],
                    "before": None,
                    "after": {"statement": statement},
                    "after_unknown": {"json": True, "statement": [{"resources": [True]}]},
                },
            }
        )
        raw = {"resource": [{"aws_s3_bucket": {"subject": {"bucket": "b", TC_KEY: planted}}}]}

        # Resolved whether or not they hold an AgentCore resource
        from_template = CloudFormationParser(resolve=True).parse(template(template_resources))
        from_plan = TerraformPlanParser(resolve=True).parse(plan).resources
        from_file = TerraformHCLParser(resolve=True).parse(raw).resources

        for resources in (from_template.resources, from_plan, from_file):
            for found in resources:
                resolution = found.resolution
                if resolution is None:  # a data source is context and carries none
                    assert found.mode == "data", found
                    continue
                assert TC_KEY not in resolution.resolved.keys(), found
                assert all(path[:1] != (TC_KEY,) for path in resolution.reads), found
                assert all(path[:1] != (TC_KEY,) for path in resolution.recovered_policies)
        # The bucket of the plan is open nowhere, so the key it no longer lists is not set
        (bucket,) = (item for item in from_plan if item.address == "aws_s3_bucket.subject")
        assert bucket.resolution is not None
        assert bucket.resolution.attribute(TC_KEY) is None
        assert bucket.resolution.attribute("bucket") is not None

    def test_the_strip_drops_the_key_and_keeps_everything_else(self) -> None:
        resolved = MapValue((("bucket", text_scalar("b")), (TC_KEY, text_scalar("x"))), rest=None)
        hole = unknown_map(UnknownReason.BUDGET).rest
        open_one = MapValue(((TC_KEY, text_scalar("x")),), rest=hole)
        kept = normalize.paths_without_facts({(TC_KEY,): 1, ("bucket",): 2, (): 3})

        assert normalize.resolved_without_facts(resolved) == MapValue(
            (("bucket", text_scalar("b")),)
        )
        stripped = normalize.resolved_without_facts(open_one)
        assert stripped is not None and stripped.keys() == () and stripped.rest is not None
        assert normalize.resolved_without_facts(None) is None
        unchanged = MapValue((("bucket", text_scalar("b")),))
        assert normalize.resolved_without_facts(unchanged) is unchanged
        assert kept == {("bucket",): 2, (): 3}
        # An open mapping that knows keys it does not list are not set keeps them
        not_set = MapValue(((TC_KEY, text_scalar("x")),), hole, frozenset({"policy"}))
        stripped = normalize.resolved_without_facts(not_set)
        assert stripped.unset == frozenset({"policy"}) and stripped.get("policy") is None

    # What an input would plant to raise a finding it does not deserve, and to pass for
    # an execution role with every AgentCore action
    OPEN_GATEWAY = {"kind": "gateway", "inbound_auth": "none"}
    WILDCARD_ROLE = {"is_agentcore_execution_role": True, "grants_all_agentcore_actions": True}
    ROLE_TRUST = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )

    def _scanned(self, site: str, *, planted: bool) -> list[dict[str, Any]]:
        """The threats of a gateway behind IAM auth and a Lambda role, from one call site."""
        gateway: dict[str, Any] = {"authorizer_type": "AWS_IAM", "kms_key_arn": "arn:aws:kms:k"}
        role: dict[str, Any] = {"name": "fn", "assume_role_policy": self.ROLE_TRUST}
        if site == "template":
            gateway = {"AuthorizerType": "AWS_IAM", "KmsKeyArn": "arn:aws:kms:k"}
            role = {"AssumeRolePolicyDocument": json.loads(self.ROLE_TRUST)}
        if planted:
            gateway[TC_KEY] = dict(self.OPEN_GATEWAY)
            role[TC_KEY] = dict(self.WILDCARD_ROLE)
        if site == "template":
            parsed = cfn_parse(
                {
                    SUBJECT: {"Type": "AWS::BedrockAgentCore::Gateway", "Properties": gateway},
                    "Planted": {"Type": "AWS::IAM::Role", "Properties": role},
                }
            )
        elif site == "plan":
            others = {"aws_iam_role.planted": {"values": role}}
            plan = plan_of("aws_bedrockagentcore_gateway", gateway, others=others)
            parsed = TerraformPlanParser(resolve=True).parse(plan)
        else:
            blocks = {
                "aws_bedrockagentcore_gateway": {"subject": gateway},
                "aws_iam_role": {"planted": role},
            }
            parsed = TerraformHCLParser(resolve=True).parse({"resource": blocks})
        report = HybridEngine().analyze(InfraGraph.from_parsed(parsed))
        return [threat.to_dict() for threat in report.threats]

    @pytest.mark.parametrize("site", ["template", "plan", "raw file"])
    def test_planted_facts_change_no_finding_of_a_whole_scan(self, site: str) -> None:
        """End to end, at each of the three call sites: the reserved key is never believed."""
        honest = self._scanned(site, planted=False)
        forged = self._scanned(site, planted=True)

        assert forged == honest
        fired = {threat["rule_id"] for threat in forged}
        assert "AGENTCORE_GATEWAY_NO_AUTH" not in fired
        assert "AGENTCORE_ROLE_SERVICE_WILDCARD" not in fired
        on_the_role = {
            threat["rule_id"]
            for threat in forged
            if threat["resource_address"] in ("Planted", "aws_iam_role.planted")
        }
        assert not {rule_id for rule_id in on_the_role if rule_id.startswith("AGENTCORE_")}

    def test_the_same_facts_written_by_a_writer_do_raise_the_findings(self) -> None:
        """The control of the test above: the planted values are ones the rules fire on."""
        graph = InfraGraph.from_parsed(
            cfn_parse({SUBJECT: {"Type": "AWS::S3::Bucket", "Properties": {}}})
        )
        gateway = graph.nodes[SUBJECT]
        gateway.resource_type = "aws_bedrockagentcore_gateway"
        gateway.properties = with_facts({}, self.OPEN_GATEWAY)
        role = graph.nodes["Role"]
        role.properties = with_facts({}, self.WILDCARD_ROLE)

        fired = {threat.rule_id for threat in HybridEngine().analyze(graph).threats}

        assert {"AGENTCORE_GATEWAY_NO_AUTH", "AGENTCORE_ROLE_SERVICE_WILDCARD"} <= fired

    def test_a_forged_fact_does_not_move_a_gateway_out_of_the_internet_zone(self) -> None:
        gateway = {
            "Type": "AWS::BedrockAgentCore::Gateway",
            "Properties": {"AuthorizerType": "NONE", TC_KEY: {"inbound_auth": "aws_iam"}},
        }

        graph = InfraGraph.from_parsed(cfn_parse({"Open": gateway}))

        assert graph.nodes["Open"].trust_zone is TrustZone.INTERNET


# -- A resource that is unknown as a whole, and a failure ------------------------------------


def _all_unknown(found: dict[str, Any], kind: Kind) -> bool:
    return found[KIND_FACT] == kind.value and all(
        value == UNKNOWN for name, value in found.items() if name != KIND_FACT
    )


class TestAResourceThatIsUnknownAsAWhole:
    GATEWAY = "AWS::BedrockAgentCore::Gateway"

    @pytest.mark.parametrize("properties", [["AuthorizerType", "NONE"], "NONE", 7, True])
    def test_properties_that_are_not_a_mapping(self, properties: Any) -> None:
        """1.0.0 skips the entry; the unit's stand-in for it is unknown as a whole."""
        parsed = cfn_parse({SUBJECT: {"Type": self.GATEWAY, "Properties": properties}})

        assert SUBJECT not in {resource.address for resource in parsed.resources}
        assert parsed.resolution is not None
        (stand_in,) = parsed.resolution.stand_ins
        assert (stand_in.address, stand_in.resource_type) == (
            SUBJECT,
            "aws_bedrockagentcore_gateway",
        )
        unresolved = stand_in.resolution.unresolved
        assert unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT

    def test_properties_a_condition_or_a_parameter_decides(self) -> None:
        for properties in (PARAM, condition({"AuthorizerType": "NONE"}, {"KmsKeyArn": "arn"})):
            parsed = cfn_parse({SUBJECT: {"Type": self.GATEWAY, "Properties": properties}})
            assert _all_unknown(facts_of(parsed, SUBJECT), Kind.GATEWAY), properties

    def test_a_template_a_macro_rewrites(self) -> None:
        subject = {"Type": self.GATEWAY, "Properties": {"AuthorizerType": "NONE"}}

        whole = cfn_parse({SUBJECT: subject}, Transform="CompanyMacro")
        one = cfn_parse({SUBJECT: {**subject, "Fn::Transform": {"Name": "CompanyMacro"}}})

        assert _all_unknown(facts_of(whole, SUBJECT), Kind.GATEWAY)
        assert _all_unknown(facts_of(one, SUBJECT), Kind.GATEWAY)

    def test_a_macro_inside_the_properties_opens_them(self) -> None:
        """What the template states is read; what a macro may add is not shown to be absent."""
        properties = {"AuthorizerType": "NONE", "Fn::Transform": {"Name": "CompanyMacro"}}

        found = cfn(Kind.GATEWAY, properties)

        assert _all_unknown(found, Kind.GATEWAY)

    def test_a_resolution_budget_that_ran_out(self) -> None:
        subject = {"Type": self.GATEWAY, "Properties": {"AuthorizerType": "NONE"}}

        parsed = CloudFormationParser(budget_limit=0, resolve=True).parse(
            template({SUBJECT: subject})
        )

        assert _all_unknown(facts_of(parsed, SUBJECT), Kind.GATEWAY)
        assert parsed.resolution is not None and parsed.resolution.truncated is True

    def test_planned_values_that_are_not_an_object(self) -> None:
        for values in (["authorizer_type"], "NONE", 7):
            assert _all_unknown(tf(Kind.GATEWAY, values), Kind.GATEWAY), values

    def test_a_body_of_a_raw_file_that_is_not_a_mapping(self) -> None:
        """1.0.0 drops the body; the unit's stand-in for it is unknown as a whole."""
        address = "aws_bedrockagentcore_gateway.subject"
        for body in (["authorizer_type"], "NONE", 7):
            parsed = TerraformHCLParser(resolve=True).parse(
                {"resource": {"aws_bedrockagentcore_gateway": {"subject": body}}}
            )
            assert address not in {resource.address for resource in parsed.resources}
            assert parsed.resolution is not None
            (stand_in,) = parsed.resolution.stand_ins
            assert stand_in.address == address
            unresolved = stand_in.resolution.unresolved
            assert unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT
            assert [gap.reason for gap in parsed.resolution.gaps] == [
                GapReason.PROPERTIES_NOT_READABLE
            ]

    @pytest.mark.parametrize(
        "resolved",
        [
            unknown_map(UnknownReason.TRANSFORM, "a macro"),
            unknown_map(UnknownReason.BUDGET),
            unknown_map(UnknownReason.MALFORMED_INPUT, "not a mapping"),
            unknown_map(UnknownReason.CONDITION, "", [NodeAttribute("aws_iam_role.agent", "arn")]),
            # What a resource reads as a whole is not what one of its properties reads
            unknown_map(UnknownReason.NO_UNKNOWN_MARKS, "", [NodeAttribute("aws_iam_role.agent")]),
            unknown_map(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", [NodeAttribute("Role", "Arn")]),
        ],
    )
    def test_every_kind_of_both_dialects(self, resolved: MapValue) -> None:
        for row in model.RESOURCE_TYPES:
            for dialect, name in (
                (Dialect.CLOUDFORMATION, row.cloudformation),
                (Dialect.TERRAFORM, row.terraform),
            ):
                found = normalize.normalize(dialect, name, {}, resolved)
                assert _all_unknown(support.facts_in(found.properties), row.kind), (name, resolved)

    def test_no_rule_fires_on_a_resource_that_is_unknown_as_a_whole(self) -> None:
        subject = {"Type": self.GATEWAY, "Properties": {"AuthorizerType": "NONE"}}
        graph = InfraGraph.from_parsed(cfn_parse({SUBJECT: subject}, Transform="CompanyMacro"))

        fired = {threat.rule_id for threat in HybridEngine().analyze(graph).threats}

        assert not fired & support.rule_ids()
        assert graph.nodes[SUBJECT].trust_zone is TrustZone.DMZ


class TestAFailure:
    """The hook never raises: what it fails on keeps its kind and says why."""

    @pytest.fixture
    def broken(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fail(*_: object) -> None:
            raise RecursionError("maximum recursion depth exceeded")

        monkeypatch.setattr(normalize, "_derive", fail)

    def test_the_resource_keeps_its_kind_and_carries_the_problem(self, broken: None) -> None:
        cloudformation = model.resource_type(Kind.GATEWAY).cloudformation
        properties = {"AuthorizerType": "NONE"}

        found = normalize.normalize(Dialect.CLOUDFORMATION, cloudformation, properties, None)

        stored_facts = support.facts_in(found.properties)
        problem = stored_facts.pop(PROBLEM_FACT)
        assert found.resource_type == "aws_bedrockagentcore_gateway"
        assert _all_unknown(stored_facts, Kind.GATEWAY)
        assert set(stored_facts) == {
            fact.name
            for fact in tc_facts.facts_of_kind(Kind.GATEWAY)
            if fact.deriver is Deriver.PARSER
        }
        assert "RecursionError" in problem and "gateway" in problem
        assert properties == {"AuthorizerType": "NONE"}

    def test_the_parsers_say_so_in_the_resolution_gaps(self, broken: None) -> None:
        subject = {"Type": "AWS::BedrockAgentCore::Gateway", "Properties": {}}
        other = {"Type": "AWS::BedrockAgentCore::Memory", "Properties": {}}
        raw = {"resource": [{"aws_bedrockagentcore_gateway": {"subject": {}}}]}

        from_template = cfn_parse({SUBJECT: subject, "Notes": other})
        from_plan = TerraformPlanParser(resolve=True).parse(
            plan_of("aws_bedrockagentcore_gateway", {})
        )
        from_file = TerraformHCLParser(resolve=True).parse(raw)

        assert from_template.resolution is not None
        (gap,) = from_template.resolution.sentences
        assert gap.startswith("the AgentCore facts of 2 of 5 resources could not be derived")
        assert f"the first is {SUBJECT}" in gap and "not evaluated" in gap
        for parsed in (from_plan, from_file):
            assert parsed.resolution is not None
            (gap,) = parsed.resolution.sentences
            assert "aws_bedrockagentcore_gateway.subject" in gap
        # Each parser hands the same on as a typed gap, for whoever counts and not reads
        (typed,) = from_template.resolution.gaps
        assert (typed.reason, typed.detail, typed.count) == (
            GapReason.FACTS_NOT_DERIVED,
            SUBJECT,
            2,
        )
        assert typed.sentence == from_template.resolution.sentences[0]
        for parsed in (from_plan, from_file):
            assert parsed.resolution is not None
            (typed,) = parsed.resolution.gaps
            assert typed.reason is GapReason.FACTS_NOT_DERIVED and typed.count == 1

    def test_no_rule_fires_on_the_resource(self, broken: None) -> None:
        subject = {
            "Type": "AWS::BedrockAgentCore::Gateway",
            "Properties": {"AuthorizerType": "NONE"},
        }
        graph = InfraGraph.from_parsed(cfn_parse({SUBJECT: subject}))

        threats = HybridEngine().analyze(graph).threats
        fired = {threat.rule_id for threat in threats if threat.resource_address == SUBJECT}
        assert not fired & support.rule_ids()

    def test_resources_of_other_types_are_parsed_as_ever(self, broken: None) -> None:
        parsed = cfn_parse({"Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"A": "b"}}})

        assert "resolution_gaps" not in parsed.metadata
        assert all(TC_KEY not in resource.properties for resource in parsed.resources)

    def test_without_a_failure_there_is_no_gap_and_no_problem_fact(self) -> None:
        for name in support.NAMES:
            for file in (*support.FORMS.values(), support.RAW_TERRAFORM):
                parsed = support.parsed(name, file)
                assert "resolution_gaps" not in parsed.metadata, (name, file)
                for resource in parsed.resources:
                    assert PROBLEM_FACT not in resource.properties.get(TC_KEY, {})

    @pytest.mark.parametrize(
        "resolved",
        [
            None,
            MapValue(),
            Scalar(),
            text_scalar("NONE"),
            ListValue((text_scalar("a"),)),
            Choice((None, MapValue())),
            Choice(()),
            "not a value",
            7,
        ],
    )
    @pytest.mark.parametrize("properties", [{}, {"AuthorizerType": 7}, None, [], "text", 7])
    def test_the_hook_takes_anything_for_properties_and_resolved_values(
        self, properties: Any, resolved: Any
    ) -> None:
        for dialect, name in (
            (Dialect.CLOUDFORMATION, "AWS::BedrockAgentCore::Gateway"),
            (Dialect.TERRAFORM, "aws_bedrockagentcore_gateway"),
            (Dialect.TERRAFORM, "aws_s3_bucket"),
            (Dialect.TERRAFORM, None),
        ):
            found = normalize.normalize(dialect, name, properties, resolved)  # type: ignore[arg-type]
            if name == "aws_s3_bucket" or name is None:
                assert found == Normalized(None, properties)
            else:
                assert support.facts_in(found.properties)[KIND_FACT] == "gateway"
                assert PROBLEM_FACT not in support.facts_in(found.properties)


# -- The tables -----------------------------------------------------------------------------


class TestTheTables:
    def test_the_names_of_the_contract_are_those_of_the_model_and_the_table(self) -> None:
        assert normalize.TC_KEY is model.RESERVED_KEY
        assert normalize.UNKNOWN is model.UNKNOWN
        assert normalize.KIND_FACT is model.KIND_FACT
        assert normalize.Dialect is tc_facts.Dialect

    def test_the_fact_table_is_consistent(self) -> None:
        assert tc_facts.check_fact_table() == []

    def test_every_cloudformation_path_the_normalizer_reads_is_in_the_vendored_schemas(
        self,
    ) -> None:
        rows = [
            SchemaRow(reading.type_name, reading.path, literal, f"{fact.key} ({kind.value})")
            for kind, fact, reading in readings(Dialect.CLOUDFORMATION)
            for literal in (None, *(literal for literal, _ in reading.values))
        ]

        assert len(rows) > 60
        assert validators.check_schema_rows(rows) == []

    def test_the_facts_the_normalizer_cites_are_verified(self) -> None:
        assert validators.check_citations(tc_facts.citations()) == []

    def test_every_fact_of_an_agentcore_resource_has_someone_who_derives_it(self) -> None:
        for kind in KINDS:
            for fact in tc_facts.facts_of_kind(kind):
                planned = {
                    dialect: [f for f, _ in derivation_plan(dialect, kind) if f is fact]
                    for dialect in Dialect
                }
                if fact.name == KIND_FACT:
                    continue
                if fact.deriver is Deriver.GRAPH:
                    assert fact.name in normalize._GRAPH_EVALUATORS, fact.name
                    assert not any(planned.values()), fact.name
                    continue
                assert planned[Dialect.CLOUDFORMATION], (kind, fact.name)
                derivation = fact.derivation(kind)
                assert bool(planned[Dialect.TERRAFORM]) != bool(derivation.terraform_gap), fact.name

    def test_the_functions_of_their_own_are_for_facts_of_the_table(self) -> None:
        for name in normalize._EVALUATORS:
            fact = tc_facts.fact(name)
            assert fact.carrier is Carrier.AGENTCORE and fact.deriver is Deriver.PARSER, name
            assert fact.type is FactType.TRI_STATE, name
        for name in normalize._GRAPH_EVALUATORS:
            fact = tc_facts.fact(name)
            assert fact.carrier is Carrier.AGENTCORE and fact.deriver is Deriver.GRAPH, name
        graph_facts = {
            fact.name
            for fact in tc_facts.FACTS
            if fact.carrier is Carrier.AGENTCORE and fact.deriver is Deriver.GRAPH
        }
        assert graph_facts == set(normalize._GRAPH_EVALUATORS)
        for kind in KINDS:
            if "jwt_issuer_only" in {fact.name for fact in tc_facts.facts_of_kind(kind)}:
                assert normalize._INBOUND_AUTH in {f.name for f in tc_facts.facts_of_kind(kind)}

    def test_no_reading_names_a_literal_and_a_value_for_present(self) -> None:
        """A literal the table does not list is unknown; "present" would say otherwise."""
        for dialect in Dialect:
            for _, fact, reading in readings(dialect):
                assert not (reading.values and reading.present is not None), (fact.name, reading)

    def test_every_terraform_argument_the_normalizer_reads_is_in_a_plan_terraform_made(
        self,
    ) -> None:
        """No provider schema is vendored: the plans of the fixtures stand in for it.

        A plan lists every argument of a resource, null when it is not set, and every
        block, empty when there is none. So each step of a path can be looked for in the
        planned values and the unknown marks of the resources of its type. What no plan
        confirms is listed here; nothing in a plan contradicts a path.
        """
        planned: dict[str, list[tuple[Any, Any]]] = {}
        folders = [support.FIXTURES / name for name in support.NAMES]
        folders.append(support.FIXTURES.parent / "agentcore_normalize" / "remaining_conditions")
        for folder in folders:
            plan = json.loads((folder / "plan.json").read_text(encoding="utf-8"))
            for change in plan["resource_changes"]:
                planned.setdefault(change["type"], []).append(
                    (change["change"]["after"], change["change"]["after_unknown"])
                )

        def confirmed(type_name: str, path: str) -> bool:
            pending = [item for pair in planned.get(type_name, []) for item in pair]
            for step in path.split("."):
                following = []
                for value in pending:
                    for member in value if isinstance(value, list) else [value]:
                        if isinstance(member, dict) and step in member:
                            following.append(member[step])
                pending = following
            return bool(pending)

        unconfirmed = {
            (reading.type_name.removeprefix(model.TERRAFORM_PREFIX), reading.path)
            for _, _, reading in readings(Dialect.TERRAFORM)
            if not confirmed(reading.type_name, reading.path)
        }

        target = "target_configuration"
        assert unconfirmed == {
            # No plan holds a harness with a JWT authorizer or an environment block, nor
            # a target of these kinds
            ("harness", "authorizer_configuration.custom_jwt_authorizer"),
            ("harness", "authorizer_configuration.custom_jwt_authorizer.allowed_audience"),
            ("harness", "authorizer_configuration.custom_jwt_authorizer.allowed_clients"),
            ("harness", "authorizer_configuration.custom_jwt_authorizer.allowed_scopes"),
            ("harness", "authorizer_configuration.custom_jwt_authorizer.custom_claim"),
            (
                "harness",
                "authorizer_configuration.custom_jwt_authorizer.allowed_workload_configuration",
            ),
            (
                "harness",
                "environment.agentcore_runtime_environment.network_configuration.network_mode",
            ),
            ("gateway_target", f"{target}.http.agentcore_runtime"),
            ("gateway_target", f"{target}.http.agentcore_runtime.arn"),
            ("gateway_target", f"{target}.http.passthrough"),
            ("gateway_target", f"{target}.inference.connector"),
            ("gateway_target", f"{target}.inference.provider"),
        }


# -- Categories and trust zones --------------------------------------------------------------


class TestCategoriesAndZones:
    def test_every_kind_the_model_describes_has_a_category_and_a_zone(self) -> None:
        assert set(catalog_aws.AGENTCORE_CATEGORIES) == set(KINDS)
        assert set(catalog_aws.AGENTCORE_TRUST_ZONES) == set(KINDS)

    def test_a_node_gets_the_category_and_zone_of_its_kind(self) -> None:
        for row in model.RESOURCE_TYPES:
            assert categorize_resource(row.terraform) is catalog_aws.AGENTCORE_CATEGORIES[row.kind]
            assert (
                infer_trust_zone(row.terraform, {}) is catalog_aws.AGENTCORE_TRUST_ZONES[row.kind]
            )

    def test_a_type_is_not_taken_for_the_one_it_starts_with(self) -> None:
        """A gateway type is a prefix of the gateway target type, and so on."""
        assert categorize_resource("aws_bedrockagentcore_gateway") is NodeCategory.NETWORK
        assert infer_trust_zone("aws_bedrockagentcore_gateway", {}) is TrustZone.DMZ
        assert infer_trust_zone("aws_bedrockagentcore_gateway_target", {}) is TrustZone.PRIVATE
        assert infer_trust_zone("aws_bedrockagentcore_policy", {}) is TrustZone.MANAGEMENT
        assert categorize_resource("aws_bedrockagentcore_memory") is NodeCategory.DATABASE
        assert infer_trust_zone("aws_bedrockagentcore_memory", {}) is TrustZone.DATA
        # A type the model does not describe: nothing is known of it
        for unlisted in (
            "aws_bedrockagentcore_gateway_rule",
            "aws_bedrockagentcore_memory_strategy",
            "aws_bedrockagentcore_policy_engine_binding",
            "aws_bedrockagentcore_runtime",
        ):
            assert categorize_resource(unlisted) is NodeCategory.UNKNOWN, unlisted
            assert infer_trust_zone(unlisted, {}) is TrustZone.PRIVATE, unlisted

    @pytest.mark.parametrize(
        ("auth", "zone"),
        [
            ("none", TrustZone.INTERNET),
            ("aws_iam", TrustZone.DMZ),
            ("custom_jwt", TrustZone.DMZ),
            ("authenticate_only", TrustZone.DMZ),
            # Only a gateway that authenticates nobody for certain is on the internet
            ("unknown", TrustZone.DMZ),
            (None, TrustZone.DMZ),
            (True, TrustZone.DMZ),
        ],
    )
    def test_a_gateway_is_on_the_internet_when_it_authenticates_nobody(
        self, auth: Any, zone: TrustZone
    ) -> None:
        facts: dict[str, Any] = {KIND_FACT: "gateway"}
        if auth is not None:
            facts["inbound_auth"] = auth

        assert infer_trust_zone("aws_bedrockagentcore_gateway", {TC_KEY: facts}) is zone

    @pytest.mark.parametrize(
        ("target", "zone"),
        [
            ("mcp_server", TrustZone.INTERNET),
            ("mcp_lambda", TrustZone.PRIVATE),
            ("http_passthrough", TrustZone.PRIVATE),
            ("unknown", TrustZone.PRIVATE),
        ],
    )
    def test_a_target_that_is_a_remote_mcp_server_is_on_the_internet(
        self, target: str, zone: TrustZone
    ) -> None:
        facts = {KIND_FACT: "gateway_target", "target_kind": target}

        assert infer_trust_zone("aws_bedrockagentcore_gateway_target", {TC_KEY: facts}) is zone

    def test_facts_of_another_kind_move_nothing(self) -> None:
        gateway = {KIND_FACT: "gateway", "inbound_auth": "none"}
        target = {KIND_FACT: "gateway_target", "target_kind": "mcp_server"}

        assert infer_trust_zone("aws_bedrockagentcore_gateway_target", {TC_KEY: gateway}) is (
            TrustZone.PRIVATE
        )
        assert infer_trust_zone("aws_bedrockagentcore_memory", {TC_KEY: gateway}) is TrustZone.DATA
        assert infer_trust_zone("aws_bedrockagentcore_gateway", {TC_KEY: target}) is TrustZone.DMZ
        assert infer_trust_zone("aws_s3_bucket", {TC_KEY: gateway}) is TrustZone.DATA
        assert infer_trust_zone("aws_bedrockagentcore_gateway", {TC_KEY: "none"}) is TrustZone.DMZ

    def test_a_zone_registered_for_exactly_the_type_yields_to_a_definite_fact(self) -> None:
        """1.0.0's order: a property override decides before any table, a registered entry
        included, so a gateway that authenticates nobody stays on the internet."""
        gateway = "aws_bedrockagentcore_gateway"
        open_gateway = {TC_KEY: {KIND_FACT: "gateway", "inbound_auth": "none"}}
        zone, category = nodes.TRUST_ZONE_MAP[gateway], nodes.CATEGORY_MAP[gateway]
        nodes.register_trust_zone(gateway, TrustZone.PRIVATE)
        nodes.register_category(gateway, NodeCategory.COMPUTE)
        try:
            assert infer_trust_zone(gateway, open_gateway) is TrustZone.INTERNET
            assert infer_trust_zone(gateway, {}) is TrustZone.PRIVATE
            assert categorize_resource(gateway) is NodeCategory.COMPUTE
            assert infer_trust_zone(f"{gateway}_target", {}) is TrustZone.PRIVATE
            assert categorize_resource(f"{gateway}_target") is NodeCategory.NETWORK
        finally:
            nodes.register_trust_zone(gateway, zone)
            nodes.register_category(gateway, category)
        assert infer_trust_zone(gateway, {}) is TrustZone.DMZ

    def test_the_zones_of_every_other_type_are_as_before(self) -> None:
        assert infer_trust_zone("aws_iam_role", {}) is TrustZone.MANAGEMENT
        assert infer_trust_zone("aws_lambda_function", {}) is TrustZone.PRIVATE
        assert infer_trust_zone("aws_s3_bucket", {}) is TrustZone.DATA
        assert infer_trust_zone("mcp_server", {"is_remote": True}) is TrustZone.INTERNET
        assert infer_trust_zone("aws_bedrock_agent", {}) is TrustZone.PRIVATE
        assert categorize_resource("aws_bedrock_agent") is NodeCategory.UNKNOWN


# -- Imports ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "first",
    [
        "threatcode.agentcore.normalize",
        "threatcode.agentcore.tc_facts",
        "threatcode.ir.nodes",
        "threatcode.parsers.cloudformation",
        "threatcode.parsers.terraform_plan",
        "threatcode.parsers.mcp_config",
        "threatcode.engine.rules.loader",
        "threatcode.agentcore.validators",
    ],
)
def test_the_modules_import_in_any_order(first: str) -> None:
    """The parsers import the normalizer, which imports the table, the model and a parser."""
    code = (
        f"import {first}\n"
        "import threatcode.agentcore.normalize, threatcode.parsers.cloudformation\n"
        "import threatcode.parsers.terraform_hcl, threatcode.ir.nodes, threatcode.cli\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        cwd=Path(__file__).resolve().parents[2],
        check=False,
    )

    assert done.returncode == 0, done.stderr


def test_an_unknown_part_keeps_what_it_reads_out_of_the_text(tmp_path: Path) -> None:
    """A read of an unknown part is an input of a computation, never the value itself."""
    read = NodeAttribute("Role", "Arn")
    function = Scalar((Unknown(UnknownReason.UNSUPPORTED_INTRINSIC, "Fn::Select", (read,)),))
    expression = Scalar((Unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (read,)),))
    runtime = model.resource_type(Kind.RUNTIME)

    def role(dialect: Dialect, name: str, key: str, value: Scalar) -> Any:
        resolved = MapValue(((key, value),))
        return support.facts_in(normalize.normalize(dialect, name, {}, resolved).properties)[
            "execution_role"
        ]

    assert role(Dialect.CLOUDFORMATION, runtime.cloudformation, "RoleArn", function) == UNKNOWN
    assert role(Dialect.TERRAFORM, runtime.terraform, "role_arn", expression) == "Role"

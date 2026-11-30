"""The AgentCore fixtures: the stacks the rule, normalizer and analysis work is tested on.

Each directory under ``tests/fixtures/agentcore`` that holds an ``intent.json`` is one
stack, written three times, with what a correct analysis of it must report:

- ``template.json``: CloudFormation in the shape ``cdk synth`` writes;
- ``template.yml``: the same stack, hand-written with short-form tags and other logical ids;
- ``main.tf``: the Terraform twin, the source another step makes ``plan.json`` from;
- ``intent.json``: the conditions present, the paths expected and what must not be
  reported, for a person to audit and a test to read.

These tests keep the four in line with each other and with the vendored AWS data:

- both templates load through the hardened loader and are detected as CloudFormation;
- every property name, enum value and attribute a template uses exists in the vendored
  CloudFormation schemas;
- the two templates are the same stack under the address map of the intent;
- no file holds an account id other than the documentation ids, a home path, or the
  name of the user or the machine the tests run on;
- every intent is well formed and cites only verified facts.

The AgentCore findings themselves do not exist yet. The templates are scanned with the
current tool only to show that nothing crashes.
"""

from __future__ import annotations

import getpass
import json
import re
import socket
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

from threatcode.agentcore import facts, snapshots
from threatcode.agentcore.facts import FactStatus
from threatcode.agentcore.snapshots import EnumMatch
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.parsers import detect_and_parse
from threatcode.parsers._yaml import load_yaml_documents
from threatcode.parsers.loading import node_budget, to_plain_tree

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"
README = FIXTURES / "README.md"

# The fixtures this module owns. Other directories here belong to other tests.
EXPECTED = (
    "anonymous_gateway",
    "aws_documented_role",
    "browser_role",
    "computed_policy",
    "conditional_allow",
    "deployed_stack",
    "explicit_deny",
    "hardened_gateway",
    "harness",
    "interpreter_role",
    "jwt_runtime",
    "lambda_target_modify",
    "own_by_name",
    "passrole_privesc",
    "permissions_boundary",
    "resource_policy_deny",
    "runtime_exec",
    "scoped_roles",
    "service_only_grant",
    "shared_wildcard_role",
)
TEMPLATES = ("template.json", "template.yml")
FILES = (*TEMPLATES, "main.tf", "intent.json")

# The account ids AWS reserves for documentation
DOCUMENTATION_ACCOUNTS = frozenset({"123456789012", "111122223333", "444455556666"})

AGENTCORE = "AWS::BedrockAgentCore::"
PROVIDER_VERSION = "6.73.0"

# Properties that hold a free-form JSON document: the schema declares no structure
# below them, so there is nothing to compare their content with
FREE_FORM = {
    "AWS::IAM::Role": ("AssumeRolePolicyDocument", "Policies.*.PolicyDocument"),
    "AWS::IAM::Policy": ("PolicyDocument",),
    "AWS::IAM::ManagedPolicy": ("PolicyDocument",),
    "AWS::ECR::Repository": ("RepositoryPolicyText",),
    "AWS::DynamoDB::Table": ("ResourcePolicy.PolicyDocument",),
}

# The types for which the fact registry cannot say what Ref returns
REF_UNRESOLVED_FACT = "cfn.ref.runtime-value"
REF_UNRESOLVED_TYPES = frozenset(
    AGENTCORE + name for name in ("Runtime", "CodeInterpreterCustom", "BrowserCustom")
)

# -- The vocabulary of an intent ------------------------------------------------------------

DIALECTS = ("cloudformation", "terraform")
CERTAINTIES = frozenset({"definite", "conditional", "absent"})
HOP_KINDS = frozenset({"assume", "influence", "access"})

# The capabilities of design 5, and one for driving a custom browser, which the design
# does not name yet
CAPABILITIES = frozenset(
    {
        "runtime.invoke",
        "runtime.exec",
        "interpreter.invoke",
        "browser.drive",
        "memory.read",
        "memory.write",
        "image.pull",
        "identity.mint_user_token",
        "vault.read",
        "gateway.invoke",
        "control.tamper",
        "control.self_modify",
        "iam.pass_role_create",
        "sts.assume",
        "lambda.modify",
        "secrets.read",
        "data.read",
        "data.write",
        "payments.process",
    }
)

# The single-resource conditions of design 6, one name per condition
CONDITIONS = frozenset(
    {
        "gateway.no_inbound_auth",
        "gateway.authenticate_only",
        "gateway.no_policy_engine",
        "gateway.policy_engine_log_only",
        "gateway.debug_exception_level",
        "gateway.jwt_without_audience_or_client",
        "gateway.no_customer_managed_key",
        "target.remote_mcp_server",
        "target.gateway_role_credentials",
        "target.static_api_key",
        "runtime.public_network",
        "runtime.secret_in_environment",
        "runtime.resource_policy_open",
        "code_interpreter.public_network",
        "code_interpreter.execution_role_attached",
        "browser.public_network",
        "browser.execution_role_attached",
        "memory.no_customer_managed_key",
        "policy.log_only_enforcement",
        "policy.validation_findings_ignored",
        "policy.permit_all",
        "role.agentcore_wildcard",
        "role.user_id_token_allowed",
        "role.trust_without_source_conditions",
        "role.full_access_managed_policy",
        "role.shared_by_agents",
    }
)

INTENT_KEYS = {
    "schema": int,
    "fixture": str,
    "purpose": str,
    "mirrors": list,
    "addresses": dict,
    "terraform_only": list,
    "entries": list,
    "conditions": list,
    "role_findings": list,
    "paths": list,
    "not_evaluable": list,
    "must_not_report": list,
    "notes": list,
}
INTENT_REQUIRED = frozenset(
    {
        "schema",
        "fixture",
        "purpose",
        "mirrors",
        "addresses",
        "entries",
        "conditions",
        "paths",
        "must_not_report",
    }
)
INTENT_SCHEMA = 1

_SLUG = re.compile(r"[a-z0-9]+(?:[-_.][a-z0-9]+)*")
_TERRAFORM_ADDRESS = re.compile(r"aws_[a-z0-9_]+\.[a-z][a-z0-9_]*")
_CDK_LOGICAL_ID = re.compile(r"[A-Za-z][A-Za-z0-9]*[0-9A-F]{8}")
_SUB_VARIABLE = re.compile(r"\$\{([^}]*)\}")


# -- Reading -------------------------------------------------------------------------------


def _tree(path: Path) -> dict[str, Any]:
    """A template as the hardened loader gives it to the parsers."""
    content = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        tree = to_plain_tree(json.loads(content), max_nodes=node_budget(len(content)))
    else:
        documents = load_yaml_documents(content, source=path.name)
        assert len(documents) == 1, f"{path}: expected one YAML document"
        tree = to_plain_tree(documents[0], max_nodes=node_budget(len(content)))
    assert isinstance(tree, dict), f"{path}: not a mapping"
    return tree


def _intent(name: str) -> dict[str, Any]:
    data = json.loads((FIXTURES / name / "intent.json").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _resources(path: Path) -> dict[str, dict[str, Any]]:
    resources = _tree(path).get("Resources")
    assert isinstance(resources, dict) and resources, f"{path}: no Resources"
    return resources


def _parameters(path: Path) -> frozenset[str]:
    parameters = _tree(path).get("Parameters") or {}
    return frozenset(parameters)


# The directories here without an intent.json. The two reference fixtures belong to the
# reference-resolution tests (tests/test_parsers/test_terraform_refs.py and
# test_cloudformation_refs.py read them), hold no intent and are not described in the
# README. deployed_gateway is one more form of anonymous_gateway, a plan over the deployed
# gateway: it has no intent of its own but is described in the README and swept like the rest.
REFERENCE_FIXTURES = ("for_each_roles", "nested_module")
FORMS_WITHOUT_INTENT = ("deployed_gateway",)


def _fixture_files() -> Iterator[Path]:
    yield README
    for name in (*EXPECTED, *FORMS_WITHOUT_INTENT):
        yield from sorted(p for p in (FIXTURES / name).rglob("*") if p.is_file())


# -- The fixtures are all there --------------------------------------------------------------


def test_the_fixtures_with_an_intent_are_the_expected_ones() -> None:
    found = sorted(p.parent.name for p in FIXTURES.glob("*/intent.json"))
    assert found == sorted(EXPECTED)


@pytest.mark.parametrize("name", EXPECTED)
def test_a_fixture_holds_its_four_files(name: str) -> None:
    missing = [file for file in FILES if not (FIXTURES / name / file).is_file()]
    assert not missing, f"{name} lacks {missing}"


# -- Loading and detection -------------------------------------------------------------------


@pytest.mark.parametrize("name", EXPECTED)
@pytest.mark.parametrize("template", TEMPLATES)
def test_a_template_loads_and_is_detected_as_cloudformation(name: str, template: str) -> None:
    path = FIXTURES / name / template
    parsed = detect_and_parse(path)
    assert parsed.format_type == "cloudformation"
    assert len(parsed.resources) == len(_resources(path))


@pytest.mark.parametrize("name", EXPECTED)
@pytest.mark.parametrize("template", TEMPLATES)
def test_the_current_tool_scans_a_template_without_crashing(name: str, template: str) -> None:
    path = FIXTURES / name / template
    graph = InfraGraph.from_parsed(detect_and_parse(path))
    report = HybridEngine().analyze(graph, input_file=f"{name}/{template}").to_dict()
    assert isinstance(report, dict)


@pytest.mark.parametrize("name", EXPECTED)
def test_the_terraform_twin_is_read_by_the_hcl_parser(name: str) -> None:
    parsed = detect_and_parse(FIXTURES / name / "main.tf")
    assert parsed.format_type == "terraform_hcl"
    assert parsed.resources


# -- The vendored schemas --------------------------------------------------------------------


def _is_intrinsic(value: object) -> bool:
    if not isinstance(value, dict) or len(value) != 1:
        return False
    key = next(iter(value))
    return key == "Ref" or key.startswith("Fn::")


_JSON_TYPES = {str: ("string",), bool: ("boolean",), int: ("integer", "number"), float: ("number",)}


def _schema_problems(type_name: str, path: str, value: object) -> Iterator[str]:
    """What the vendored schema of ``type_name`` does not know about ``value`` at ``path``."""
    if _is_intrinsic(value) or path in FREE_FORM.get(type_name, ()):
        return
    if isinstance(value, dict):
        for key, item in value.items():
            named = f"{path}.{key}" if path else key
            if snapshots.has_property(type_name, named):
                yield from _schema_problems(type_name, named, item)
            elif path and snapshots.has_property(type_name, f"{path}.*"):
                # A map: the key is data, the schema describes the values
                yield from _schema_problems(type_name, f"{path}.*", item)
            else:
                yield f"{named}: not a property of {type_name}"
        return
    if isinstance(value, list):
        if not snapshots.has_property(type_name, f"{path}.*"):
            yield f"{path}: {type_name} does not take a list here"
            return
        for item in value:
            yield from _schema_problems(type_name, f"{path}.*", item)
        return
    info = snapshots.property_info(type_name, path)
    assert info is not None, path
    if snapshots.classify_enum_value(type_name, path, value) is EnumMatch.UNKNOWN:
        yield f"{path}: {value!r} is not one of {info.enum}"
    expected = _JSON_TYPES.get(type(value), ())
    if info.types and not set(expected) & set(info.types):
        yield f"{path}: {value!r} is not of type {' or '.join(info.types)}"
    if isinstance(value, str) and info.pattern is not None:
        try:
            fits = re.search(info.pattern, value) is not None
        except re.error:
            fits = True  # a pattern Python cannot read proves nothing
        if not fits:
            yield f"{path}: {value!r} does not match {info.pattern}"


@pytest.mark.parametrize("name", EXPECTED)
@pytest.mark.parametrize("template", TEMPLATES)
def test_every_property_and_enum_value_is_in_the_vendored_schemas(name: str, template: str) -> None:
    problems: list[str] = []
    for logical_id, resource in _resources(FIXTURES / name / template).items():
        type_name = resource.get("Type")
        assert isinstance(type_name, str), logical_id
        if not snapshots.has_resource_type(type_name):
            # An AgentCore type the snapshot does not hold cannot be checked: a failure
            assert not type_name.startswith(AGENTCORE), f"{logical_id}: {type_name} not vendored"
            continue
        properties = resource.get("Properties") or {}
        problems.extend(f"{logical_id}: {p}" for p in _schema_problems(type_name, "", properties))
        problems.extend(
            f"{logical_id}: required property {required} is not set"
            for required in snapshots.required_properties(type_name)
            if required not in properties
        )
    assert not problems, "\n".join(problems)


def test_the_free_form_properties_have_no_structure_in_the_schemas() -> None:
    """So that the list above cannot hide a property the schemas do describe."""
    for type_name, paths in FREE_FORM.items():
        for path in paths:
            assert snapshots.has_property(type_name, path), (type_name, path)
            assert not snapshots.has_property(type_name, f"{path}.Statement"), (type_name, path)
            assert not snapshots.has_property(type_name, f"{path}.*"), (type_name, path)


def test_the_schema_check_finds_what_the_schemas_do_not_know() -> None:
    gateway = AGENTCORE + "Gateway"
    good = {"Name": "tools-gateway", "AuthorizerType": "NONE", "RoleArn": {"Ref": "Role"}}
    assert not list(_schema_problems(gateway, "", good))
    assert list(_schema_problems(gateway, "", {"Nmae": "tools-gateway"})) == [
        f"Nmae: not a property of {gateway}"
    ]
    (problem,) = _schema_problems(gateway, "", {"AuthorizerType": "OPEN"})
    assert problem.startswith("AuthorizerType: 'OPEN' is not one of")
    (problem,) = _schema_problems(gateway, "", {"Name": "tools_gateway"})
    assert problem.startswith("Name: 'tools_gateway' does not match")
    (problem,) = _schema_problems(gateway, "", {"Name": ["tools-gateway"]})
    assert problem == f"Name: {gateway} does not take a list here"
    nested = {"PolicyEngineConfiguration": {"Arn": {"Ref": "Engine"}, "Mood": "ENFORCE"}}
    assert list(_schema_problems(gateway, "", nested)) == [
        f"PolicyEngineConfiguration.Mood: not a property of {gateway}"
    ]
    memory = AGENTCORE + "Memory"
    (problem,) = _schema_problems(memory, "", {"EventExpiryDuration": "30"})
    assert problem == "EventExpiryDuration: '30' is not of type integer"
    # The keys of a map are data; its values are checked
    runtime = AGENTCORE + "Runtime"
    assert not list(_schema_problems(runtime, "", {"EnvironmentVariables": {"ANY_NAME": "x"}}))
    (problem,) = _schema_problems(runtime, "", {"EnvironmentVariables": {"ANY_NAME": 1}})
    assert problem == "EnvironmentVariables.*: 1 is not of type string"


def _references(value: object) -> Iterator[tuple[str, str | None]]:
    """Every (logical name, attribute) a value refers to; the attribute is None for Ref."""
    if isinstance(value, list):
        for item in value:
            yield from _references(item)
        return
    if not isinstance(value, dict):
        return
    if _is_intrinsic(value):
        key, argument = next(iter(value.items()))
        if key == "Ref":
            yield str(argument), None
        elif key == "Fn::GetAtt":
            parts = argument.split(".", 1) if isinstance(argument, str) else list(argument)
            yield str(parts[0]), str(parts[1])
        elif key == "Fn::Sub":
            text = argument if isinstance(argument, str) else argument[0]
            for variable in _SUB_VARIABLE.findall(text):
                if not variable.startswith("!"):
                    target, _, attribute = variable.partition(".")
                    yield target, attribute or None
            if not isinstance(argument, str):
                yield from _references(argument[1])
        else:
            yield from _references(argument)
        return
    for item in value.values():
        yield from _references(item)


@pytest.mark.parametrize("name", EXPECTED)
@pytest.mark.parametrize("template", TEMPLATES)
def test_every_reference_names_something_the_template_holds(name: str, template: str) -> None:
    path = FIXTURES / name / template
    resources = _resources(path)
    parameters = _parameters(path)
    ref_settled = facts.fact(REF_UNRESOLVED_FACT).status is FactStatus.VERIFIED
    problems: list[str] = []
    for logical_id, resource in resources.items():
        depends_on = resource.get("DependsOn") or []
        for dependency in [depends_on] if isinstance(depends_on, str) else depends_on:
            if dependency not in resources:
                problems.append(f"{logical_id}: DependsOn {dependency} is not a resource")
        for target, attribute in _references(resource.get("Properties")):
            if target.startswith("AWS::") or target in parameters:
                if attribute is not None:
                    problems.append(f"{logical_id}: {target}.{attribute} has no attributes")
                continue
            if target not in resources:
                problems.append(f"{logical_id}: {target} is not in the template")
                continue
            type_name = resources[target]["Type"]
            if attribute is None:
                if type_name in REF_UNRESOLVED_TYPES and not ref_settled:
                    problems.append(
                        f"{logical_id}: Ref on {target} ({type_name}), whose Ref value is "
                        f"unresolved (fact {REF_UNRESOLVED_FACT}); use Fn::GetAtt"
                    )
            elif snapshots.has_resource_type(type_name):
                if attribute not in snapshots.getatt_attributes(type_name):
                    problems.append(f"{logical_id}: {type_name} has no attribute {attribute}")
    assert not problems, "\n".join(problems)


def _policy_actions(value: object) -> Iterator[str]:
    """Every Action and NotAction entry below ``value``."""
    if isinstance(value, list):
        for item in value:
            yield from _policy_actions(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key in ("Action", "NotAction"):
                yield from ([item] if isinstance(item, str) else item)
            else:
                yield from _policy_actions(item)


@pytest.mark.parametrize("name", EXPECTED)
def test_every_action_of_a_vendored_service_is_a_known_action(name: str) -> None:
    unknown: list[str] = []
    for action in _policy_actions(_resources(FIXTURES / name / "template.json")):
        service, _, operation = action.partition(":")
        if "*" in action or "?" in action or service not in snapshots.iam_services():
            continue
        if not operation or not snapshots.is_known_action(action):
            unknown.append(action)
    assert not unknown, f"{name}: not in the vendored IAM reference: {sorted(set(unknown))}"


# -- The two templates are one stack ---------------------------------------------------------


class _Twin:
    """One template of a fixture, read in the names of the intent."""

    def __init__(self, name: str, template: str, addresses: Mapping[str, Mapping[str, Any]]):
        path = FIXTURES / name / template
        self.resources = _resources(path)
        self.parameters = _parameters(path)
        column = "json" if template.endswith(".json") else "yaml"
        self.keys = {str(entry[column]): key for key, entry in addresses.items()}

    def _reference(self, target: str, attribute: str | None) -> tuple[Any, ...]:
        if target.startswith("AWS::"):
            return ("pseudo", target)
        if target in self.parameters:
            return ("parameter", target)
        key = self.keys[target]
        if attribute is None:
            # Ref and Fn::GetAtt of the identifier are one value where the schema names it
            type_name = self.resources[target]["Type"]
            returned = snapshots.ref_returns(type_name) if _vendored(type_name) else ()
            return ("attribute", key, returned[0]) if len(returned) == 1 else ("ref", key)
        return ("attribute", key, attribute)

    def _segments(self, value: object) -> list[tuple[Any, ...]] | None:
        """The pieces of a text value in order; None when ``value`` is not text."""
        if isinstance(value, str):
            return [("text", value)]
        if not _is_intrinsic(value):
            return None
        assert isinstance(value, dict)
        key, argument = next(iter(value.items()))
        if key == "Ref":
            return [self._reference(str(argument), None)]
        if key == "Fn::GetAtt":
            parts = argument.split(".", 1) if isinstance(argument, str) else list(argument)
            return [self._reference(str(parts[0]), str(parts[1]))]
        if key == "Fn::Join":
            delimiter, members = argument
            pieces: list[tuple[Any, ...]] = []
            for index, member in enumerate(members):
                if index and delimiter:
                    pieces.append(("text", delimiter))
                inner = self._segments(member)
                assert inner is not None, f"Fn::Join over a member that is not text: {member!r}"
                pieces.extend(inner)
            return pieces
        if key == "Fn::Sub":
            assert isinstance(argument, str), "Fn::Sub with a variable map is not used here"
            pieces = []
            position = 0
            for found in _SUB_VARIABLE.finditer(argument):
                pieces.append(("text", argument[position : found.start()]))
                variable = found.group(1)
                if variable.startswith("!"):
                    pieces.append(("text", "${" + variable[1:] + "}"))
                else:
                    target, _, attribute = variable.partition(".")
                    pieces.append(self._reference(target, attribute or None))
                position = found.end()
            pieces.append(("text", argument[position:]))
            return pieces
        raise AssertionError(f"an intrinsic function the comparison does not read: {key}")

    def canonical(self, value: object) -> object:
        """``value`` with references in intent names and text in one form."""
        segments = self._segments(value)
        if segments is not None:
            merged: list[tuple[Any, ...]] = []
            for segment in segments:
                if segment[0] == "text" and merged and merged[-1][0] == "text":
                    merged[-1] = ("text", merged[-1][1] + segment[1])
                elif segment != ("text", ""):
                    merged.append(segment)
            return ("value", tuple(merged))
        if isinstance(value, dict):
            return {key: self.canonical(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.canonical(item) for item in value]
        return value

    def stack(self) -> dict[str, Any]:
        stack: dict[str, Any] = {}
        for logical_id, resource in self.resources.items():
            depends_on = resource.get("DependsOn") or []
            depends_on = [depends_on] if isinstance(depends_on, str) else depends_on
            stack[self.keys[logical_id]] = {
                "Type": resource["Type"],
                "Properties": self.canonical(resource.get("Properties") or {}),
                "DependsOn": sorted(self.keys[dependency] for dependency in depends_on),
            }
        return stack


def _vendored(type_name: str) -> bool:
    return snapshots.has_resource_type(type_name)


def _differences(first: object, second: object, where: str = "") -> Iterator[str]:
    if isinstance(first, dict) and isinstance(second, dict):
        for key in sorted(set(first) | set(second)):
            if key not in first or key not in second:
                yield f"{where}.{key}: only in the {'YAML' if key in second else 'JSON'} twin"
            else:
                yield from _differences(first[key], second[key], f"{where}.{key}")
    elif isinstance(first, list) and isinstance(second, list) and len(first) == len(second):
        for index, (left, right) in enumerate(zip(first, second)):
            yield from _differences(left, right, f"{where}[{index}]")
    elif first != second:
        yield f"{where}: JSON has {first!r}, YAML has {second!r}"


@pytest.mark.parametrize("name", EXPECTED)
def test_the_address_map_names_every_resource_of_both_templates(name: str) -> None:
    addresses = _intent(name)["addresses"]
    for template, column in zip(TEMPLATES, ("json", "yaml")):
        mapped = [entry[column] for entry in addresses.values()]
        assert len(set(mapped)) == len(mapped), f"{name}: an id is mapped twice ({column})"
        assert sorted(mapped) == sorted(_resources(FIXTURES / name / template)), column
    for key, entry in addresses.items():
        resources = _resources(FIXTURES / name / "template.json")
        assert resources[entry["json"]]["Type"] == entry["type"], key


@pytest.mark.parametrize("name", EXPECTED)
def test_the_json_and_yaml_twins_describe_the_same_stack(name: str) -> None:
    addresses = _intent(name)["addresses"]
    json_twin = _Twin(name, "template.json", addresses).stack()
    yaml_twin = _Twin(name, "template.yml", addresses).stack()
    differences = list(_differences(json_twin, yaml_twin))
    assert not differences, "\n".join(differences)


@pytest.mark.parametrize("name", EXPECTED)
def test_the_twins_differ_in_form_as_intended(name: str) -> None:
    """JSON as cdk synth writes it; YAML by hand, with short-form tags and other ids."""
    directory = FIXTURES / name
    json_resources = _resources(directory / "template.json")
    for logical_id, resource in json_resources.items():
        assert _CDK_LOGICAL_ID.fullmatch(logical_id), f"{logical_id}: no hash suffix"
        assert resource.get("Metadata", {}).get("aws:cdk:path"), f"{logical_id}: no cdk path"
    json_text = (directory / "template.json").read_text(encoding="utf-8")
    assert "Fn::GetAtt" in json_text and "!GetAtt" not in json_text
    yaml_text = (directory / "template.yml").read_text(encoding="utf-8")
    assert "!GetAtt " in yaml_text or "!Ref " in yaml_text or "!Sub " in yaml_text
    assert "Fn::" not in yaml_text, "the YAML twin uses short-form tags only"
    assert not set(json_resources) & set(_resources(directory / "template.yml"))


def test_the_comparison_tells_two_stacks_apart() -> None:
    """The twin comparison is not vacuous: a changed value and a changed reference show."""
    name = "shared_wildcard_role"
    addresses = _intent(name)["addresses"]
    twin = _Twin(name, "template.json", addresses)
    stack = twin.stack()
    assert not list(_differences(stack, twin.stack()))
    changed = json.loads(json.dumps(twin.resources))
    key, entry = next(
        (key, entry) for key, entry in addresses.items() if entry["type"] == AGENTCORE + "Memory"
    )
    changed[entry["json"]]["Properties"]["EventExpiryDuration"] = 31
    twin.resources = changed
    assert list(_differences(stack, twin.stack())) == [
        f".{key}.Properties.EventExpiryDuration: JSON has 30, YAML has 31"
    ]
    # A Join and a Sub of the same pieces are one value; another pseudo parameter is not
    joined = {"Fn::Join": ["", ["arn:", {"Ref": "AWS::Partition"}, ":s3:::", "a", "/*"]]}
    assert twin.canonical(joined) == twin.canonical({"Fn::Sub": "arn:${AWS::Partition}:s3:::a/*"})
    assert twin.canonical(joined) != twin.canonical({"Fn::Sub": "arn:${AWS::Region}:s3:::a/*"})
    # Ref is the identifier where the schema names one property for it
    assert twin.canonical({"Ref": entry["json"]}) == twin.canonical(
        {"Fn::GetAtt": [entry["json"], "MemoryArn"]}
    )
    assert twin.canonical({"Ref": entry["json"]}) != twin.canonical(
        {"Fn::GetAtt": [entry["json"], "MemoryId"]}
    )


# -- Nothing that identifies a person, a machine or a real account -------------------------


def _own_names() -> list[str]:
    """The user name and the machine name here, unless too generic to search for."""
    generic = {"root", "runner", "user", "admin", "ubuntu", "build", "jenkins", "localhost"}
    names = []
    try:
        names.append(getpass.getuser())
    except (KeyError, OSError):
        pass
    names.append(socket.gethostname().split(".")[0])
    return sorted({n.lower() for n in names if len(n) >= 4 and n.lower() not in generic})


def _identity_problems(raw: bytes, own_names: list[str]) -> list[str]:
    """What in the bytes of a file names a real account, a person or a machine."""
    problems = []
    if any(byte > 127 for byte in raw):
        problems.append("a character that is not ASCII")
    text = raw.decode("utf-8", errors="replace")
    accounts = set(re.findall(r"(?<![0-9])[0-9]{12}(?![0-9])", text))
    if accounts - DOCUMENTATION_ACCOUNTS:
        problems.append(f"account ids {sorted(accounts - DOCUMENTATION_ACCOUNTS)}")
    if re.search(r"/(?:Users|home)/|[A-Za-z]:\\\\?Users", text):
        problems.append("a home path")
    lowered = text.lower()
    for own in own_names:
        if re.search(rf"(?<![a-z0-9]){re.escape(own)}(?![a-z0-9])", lowered):
            problems.append("the name of this user or machine")
    return problems


def test_no_file_identifies_an_account_a_person_or_a_machine() -> None:
    own_names = _own_names()
    problems = [
        f"{path.relative_to(FIXTURES)}: {problem}"
        for path in _fixture_files()
        for problem in _identity_problems(path.read_bytes(), own_names)
    ]
    assert not problems, "\n".join(problems)


def test_the_identity_check_finds_what_it_looks_for() -> None:
    clean = b"arn:aws:iam::123456789012:role/agent and 111122223333 and 444455556666"
    assert not _identity_problems(clean, ["somebody"])
    assert not _identity_problems(b"a serial number 1234567890123", [])
    assert _identity_problems(b"arn:aws:iam::999999999999:role/agent", []) == [
        "account ids ['999999999999']"
    ]
    assert _identity_problems(b"/Users/somebody/project", []) == ["a home path"]
    assert _identity_problems(b"/home/somebody/project", []) == ["a home path"]
    assert _identity_problems(b"C:\\Users\\somebody", []) == ["a home path"]
    assert _identity_problems(b"built by Somebody.", ["somebody"]) == [
        "the name of this user or machine"
    ]
    assert not _identity_problems(b"somebodyelse", ["somebody"])
    assert _identity_problems("a dash \u2014 here".encode(), []) == [
        "a character that is not ASCII"
    ]


# -- The Terraform sources -------------------------------------------------------------------


def _without_strings(text: str) -> str:
    """HCL text with every quoted string emptied and every comment removed."""
    lines = []
    for line in text.split("\n"):
        line = re.sub(r'"(?:[^"\\]|\\.)*"', '""', line)
        lines.append(line.split("#", 1)[0])
    return "\n".join(lines)


@pytest.mark.parametrize("name", EXPECTED)
def test_the_terraform_twin_can_be_planned_offline(name: str) -> None:
    """What the guarded plan script requires of a fixture's sources."""
    text = (FIXTURES / name / "main.tf").read_text(encoding="utf-8")
    code = _without_strings(text)
    assert f'version = "{PROVIDER_VERSION}"' in re.sub(r" +", " ", text)
    assert '"hashicorp/aws"' in text
    assert len(re.findall(r"^provider\b", code, flags=re.M)) == 1
    for switch in (
        "skip_credentials_validation",
        "skip_requesting_account_id",
        "skip_metadata_api_check",
        "skip_region_validation",
    ):
        assert re.search(rf"^\s*{switch}\s*=\s*true\s*$", code, flags=re.M), switch
    assert "<<" not in code, "heredocs are not allowed"
    assert "//" not in code and "/*" not in code, "only # comments are allowed"
    assert not re.search(r"\b(?:backend|cloud|module|provisioner)\b", code)
    assert not re.search(r"\b(?:file|templatefile|fileset|filebase64)\s*\(", code)
    data_sources = set(re.findall(r'^data\s+"([^"]+)"', text, flags=re.M))
    assert data_sources <= {"aws_iam_policy_document"}, data_sources
    resource_types = re.findall(r'^resource\s+"([^"]+)"', text, flags=re.M)
    assert resource_types and all(t.startswith("aws_") for t in resource_types)


def _terraform_addresses(name: str) -> set[str]:
    text = (FIXTURES / name / "main.tf").read_text(encoding="utf-8")
    return {
        f"{kind}.{label}"
        for kind, label in re.findall(r'^resource\s+"([^"]+)"\s+"([^"]+)"', text, flags=re.M)
    }


@pytest.mark.parametrize("name", EXPECTED)
def test_every_terraform_resource_is_accounted_for(name: str) -> None:
    intent = _intent(name)
    declared = _terraform_addresses(name)
    mapped = [e["terraform"] for e in intent["addresses"].values() if e["terraform"] is not None]
    only = [entry["address"] for entry in intent.get("terraform_only", [])]
    assert len(set(mapped + only)) == len(mapped + only), f"{name}: an address is listed twice"
    assert sorted(mapped + only) == sorted(declared)


# -- The intents ---------------------------------------------------------------------------


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _fact_problems(ids: object, where: str) -> Iterator[str]:
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        yield f"{where}: facts must be a list of fact ids"
        return
    registry = facts.load_facts()
    for fact_id in ids:
        if registry.get(fact_id) is None:
            yield f"{where}: no fact {fact_id}"
        elif not registry.is_verified(fact_id):
            yield f"{where}: fact {fact_id} is not verified"


def _certainty_problems(value: object, where: str) -> Iterator[str]:
    if not isinstance(value, dict) or sorted(value) != sorted(DIALECTS):
        yield f"{where}: certainty must be given for {' and '.join(DIALECTS)}"
        return
    for dialect, entry in value.items():
        if not isinstance(entry, dict) or sorted(entry) != ["value", "why"]:
            yield f"{where}.{dialect}: needs a value and a why"
        elif entry["value"] not in CERTAINTIES or not _text(entry["why"]):
            yield f"{where}.{dialect}: {entry['value']!r} is not a certainty, or no reason"
    if all(isinstance(e, dict) and e.get("value") == "absent" for e in value.values()):
        yield f"{where}: absent in both dialects belongs in must_not_report"


def _path_problems(path: object, names: Mapping[str, Any], where: str) -> Iterator[str]:
    required = {"id", "summary", "entry", "target", "capability", "hops", "certainty", "facts"}
    if not isinstance(path, dict) or set(path) != required:
        yield f"{where}: a path has exactly the keys {sorted(required)}"
        return
    if not _SLUG.fullmatch(str(path["id"])) or not _text(path["summary"]):
        yield f"{where}: needs a slug id and a summary"
    for end in ("entry", "target"):
        if path[end] not in names:
            yield f"{where}: {end} {path[end]!r} is not in addresses"
    if path["capability"] not in CAPABILITIES:
        yield f"{where}: unknown capability {path['capability']!r}"
    hops = path["hops"]
    if not isinstance(hops, list) or not hops:
        yield f"{where}: needs at least one hop"
        return
    for index, hop in enumerate(hops):
        at = f"{where}.hops[{index}]"
        last = index == len(hops) - 1
        keys = {"kind", "capability", "from", "to", "actions"}
        if not isinstance(hop, dict) or not keys <= set(hop) or set(hop) - keys - {"gains", "note"}:
            yield f"{at}: a hop has kind, capability, from, to, actions and may have gains, note"
            continue
        if hop["kind"] not in HOP_KINDS or hop["capability"] not in CAPABILITIES:
            yield f"{at}: unknown kind or capability"
        if hop["from"] not in names or hop["to"] not in names:
            yield f"{at}: from and to must be in addresses"
        if not isinstance(hop["actions"], list) or not all(_text(a) for a in hop["actions"]):
            yield f"{at}: actions must be a list of IAM actions"
        if (hop["kind"] == "assume") != ("gains" in hop):
            yield f"{at}: exactly the assume hops name the role they gain"
        elif "gains" in hop and names.get(hop["gains"], {}).get("type") != "AWS::IAM::Role":
            yield f"{at}: gains must name a role in addresses"
        if not last and hop["kind"] != "assume":
            yield f"{at}: only an assume hop can be followed by another hop"
        if index and hop["from"] != hops[index - 1]["to"]:
            yield f"{at}: starts at {hop['from']}, the hop before ends at {hops[index - 1]['to']}"
    first, final = hops[0], hops[-1]
    if isinstance(first, dict) and first.get("from") != path["entry"]:
        yield f"{where}: the first hop does not start at the entry"
    if isinstance(final, dict) and (
        final.get("to") != path["target"] or final.get("capability") != path["capability"]
    ):
        yield f"{where}: the last hop does not end at the target with the path's capability"
    yield from _certainty_problems(path["certainty"], where)
    yield from _fact_problems(path["facts"], where)


def _only_in_problems(item: Mapping[str, Any], where: str) -> Iterator[str]:
    """``only_in`` names the dialects an entry holds in, each with the reason, and not all."""
    only_in = item.get("only_in")
    if only_in is not None and (
        not isinstance(only_in, dict)
        or not only_in
        or not set(only_in) < set(DIALECTS)
        or not all(_text(reason) for reason in only_in.values())
    ):
        yield f"{where}: only_in names some of {' and '.join(DIALECTS)}, each with a reason"


def _intent_problems(name: str, intent: Mapping[str, Any]) -> Iterator[str]:
    """Why ``intent`` is not a well-formed intent of the fixture ``name``; nothing if it is."""
    for key in sorted(INTENT_REQUIRED - set(intent)):
        yield f"missing {key}"
    for key, value in intent.items():
        if key not in INTENT_KEYS:
            yield f"unknown key {key}"
        elif not isinstance(value, INTENT_KEYS[key]) or isinstance(value, bool):
            yield f"{key} must be a {INTENT_KEYS[key].__name__}"
    mistyped = [
        k for k in INTENT_REQUIRED & set(intent) if not isinstance(intent[k], INTENT_KEYS[k])
    ]
    if mistyped or INTENT_REQUIRED - set(intent):
        return  # nothing below can be read
    if intent["schema"] != INTENT_SCHEMA or intent["fixture"] != name:
        yield "schema or fixture name is wrong"
    if not _text(intent["purpose"]):
        yield "purpose is empty"
    # Empty for a control that mirrors no published source
    yield from _fact_problems(intent["mirrors"], "mirrors")

    names = intent["addresses"]
    for key, entry in names.items():
        at = f"addresses.{key}"
        if not _SLUG.fullmatch(key) or not isinstance(entry, dict):
            yield f"{at}: a name is a slug and maps to an object"
        elif set(entry) != {"type", "json", "yaml", "terraform"}:
            yield f"{at}: needs type, json, yaml and terraform"
        elif not all(_text(entry[column]) for column in ("type", "json", "yaml")):
            yield f"{at}: type, json and yaml must be text"
        elif entry["terraform"] is not None and not _TERRAFORM_ADDRESS.fullmatch(
            str(entry["terraform"])
        ):
            yield f"{at}: {entry['terraform']!r} is not a Terraform resource address"

    for index, entry in enumerate(intent.get("terraform_only", [])):
        at = f"terraform_only[{index}]"
        if not isinstance(entry, dict) or set(entry) != {"address", "why"}:
            yield f"{at}: needs an address and a why"
        elif not _TERRAFORM_ADDRESS.fullmatch(str(entry["address"])) or not _text(entry["why"]):
            yield f"{at}: not an address, or no reason"

    entry_types = {AGENTCORE + "Runtime", AGENTCORE + "Harness", AGENTCORE + "Gateway"}
    for key in intent["entries"]:
        if key not in names or names[key]["type"] not in entry_types:
            yield f"entries: {key!r} is not a runtime, a harness or a gateway in addresses"
    agents = {k for k, e in names.items() if e["type"] in entry_types - {AGENTCORE + "Gateway"}}
    if not agents <= set(intent["entries"]):
        yield f"entries: every runtime and harness is an entry; missing {sorted(agents)}"

    seen: set[tuple[str, str]] = set()
    for index, item in enumerate(intent["conditions"]):
        at = f"conditions[{index}]"
        keys = {"resource", "condition", "description", "derived_fact", "facts"}
        may_have = {"note", "unknown_in"}
        if not isinstance(item, dict) or not keys <= set(item) or set(item) - keys - may_have:
            yield f"{at}: needs {sorted(keys)} and may have a note and unknown_in"
            continue
        # The dialects whose input cannot determine the derived fact, each with the reason:
        # the fact is unknown there, so the condition must not be reported in that dialect
        unknown_in = item.get("unknown_in")
        if unknown_in is not None and (
            not isinstance(unknown_in, dict)
            or not unknown_in
            or not set(unknown_in) < set(DIALECTS)
            or not all(_text(reason) for reason in unknown_in.values())
        ):
            yield f"{at}: unknown_in names some of {' and '.join(DIALECTS)}, each with a reason"
        if item["resource"] not in names or item["condition"] not in CONDITIONS:
            yield f"{at}: unknown resource or condition"
        if not _text(item["description"]) or not _text(item["derived_fact"]):
            yield f"{at}: needs a description and the derived fact"
        if (item["resource"], item["condition"]) in seen:
            yield f"{at}: listed twice"
        seen.add((item["resource"], item["condition"]))
        yield from _fact_problems(item["facts"], at)
        if not item["facts"]:
            yield f"{at}: cites no fact"

    for index, item in enumerate(intent.get("role_findings", [])):
        at = f"role_findings[{index}]"
        keys = {"role", "capability", "description", "facts"}
        if not isinstance(item, dict) or not keys <= set(item) or set(item) - keys - {"only_in"}:
            yield f"{at}: needs {sorted(keys)} and may have only_in"
            continue
        yield from _only_in_problems(item, at)
        if names.get(item["role"], {}).get("type") != "AWS::IAM::Role":
            yield f"{at}: {item['role']!r} is not a role in addresses"
        if item["capability"] not in CAPABILITIES or not _text(item["description"]):
            yield f"{at}: unknown capability, or no description"
        yield from _fact_problems(item["facts"], at)

    ids = [path.get("id") for path in intent["paths"] if isinstance(path, dict)]
    if len(set(ids)) != len(ids):
        yield "paths: an id is used twice"
    identities = set()
    for index, path in enumerate(intent["paths"]):
        yield from _path_problems(path, names, f"paths[{index}]")
        if isinstance(path, dict):
            identity = (path.get("entry"), path.get("target"), path.get("capability"))
            if identity in identities:
                yield f"paths[{index}]: a second path for {identity}"
            identities.add(identity)
            if path.get("entry") not in intent["entries"]:
                yield f"paths[{index}]: its entry is not listed in entries"

    for index, item in enumerate(intent.get("not_evaluable", [])):
        at = f"not_evaluable[{index}]"
        keys = {"resource", "description", "why", "facts"}
        if not isinstance(item, dict) or not keys <= set(item) or set(item) - keys - {"only_in"}:
            yield f"{at}: needs {sorted(keys)} and may have only_in"
            continue
        yield from _only_in_problems(item, at)
        if item["resource"] not in names or not _text(item["description"]):
            yield f"{at}: unknown resource, or no description"
        why = item["why"]
        if not isinstance(why, dict) or sorted(why) != sorted(DIALECTS):
            yield f"{at}: why must be given for {' and '.join(DIALECTS)}"
        elif not all(_text(reason) for reason in why.values()):
            yield f"{at}: an empty reason"
        yield from _fact_problems(item["facts"], at)

    if not intent["must_not_report"]:
        yield "must_not_report is empty: say what a wrong analysis would report here"
    optional = {"entry", "target", "capability", "resource", "condition", "facts"}
    for index, item in enumerate(intent["must_not_report"]):
        at = f"must_not_report[{index}]"
        if not isinstance(item, dict) or not {"what", "why"} <= set(item):
            yield f"{at}: needs what and why"
            continue
        if set(item) - {"what", "why"} - optional:
            yield f"{at}: unknown keys {sorted(set(item) - {'what', 'why'} - optional)}"
        if not _text(item["what"]) or not _text(item["why"]):
            yield f"{at}: what and why must be text"
        for end in ("entry", "target", "resource"):
            if end in item and item[end] not in names:
                yield f"{at}: {end} {item[end]!r} is not in addresses"
        if "capability" in item and item["capability"] not in CAPABILITIES:
            yield f"{at}: unknown capability"
        if "condition" in item and item["condition"] not in CONDITIONS:
            yield f"{at}: unknown condition"
        if "condition" in item and (item.get("resource"), item["condition"]) in seen:
            yield f"{at}: the condition is also listed as present"
        if all(end in item for end in ("entry", "target", "capability")):
            if (item["entry"], item["target"], item["capability"]) in identities:
                yield f"{at}: the path is also listed as expected"
        yield from _fact_problems(item.get("facts", []), at)

    for index, note in enumerate(intent.get("notes", [])):
        if not _text(note):
            yield f"notes[{index}]: empty"


@pytest.mark.parametrize("name", EXPECTED)
def test_an_intent_is_well_formed_and_cites_verified_facts(name: str) -> None:
    problems = list(_intent_problems(name, _intent(name)))
    assert not problems, "\n".join(problems)


def _broken_intents() -> Iterator[tuple[str, dict[str, Any], str]]:
    """Intents that are wrong in one way each, with a word of the problem to expect."""
    good = _intent("shared_wildcard_role")

    def changed(change: Any) -> dict[str, Any]:
        copy = json.loads(json.dumps(good))
        change(copy)
        return copy

    yield "no purpose", changed(lambda i: i.pop("purpose")), "missing purpose"
    yield "extra key", changed(lambda i: i.update(extra=1)), "unknown key extra"
    yield (
        "an unknown fact",
        changed(lambda i: i["mirrors"].append("research.nobody.nothing")),
        "no fact research.nobody.nothing",
    )
    yield (
        "a fact that is not verified",
        changed(lambda i: i["paths"][0]["facts"].append(REF_UNRESOLVED_FACT)),
        "is not verified",
    )
    yield (
        "an unknown capability",
        changed(lambda i: i["paths"][0].update(capability="runtime.teleport")),
        "unknown capability",
    )
    yield (
        "an unknown certainty",
        changed(lambda i: i["paths"][0]["certainty"]["terraform"].update(value="likely")),
        "is not a certainty",
    )
    yield (
        "a certainty for one dialect",
        changed(lambda i: i["paths"][0]["certainty"].pop("terraform")),
        "certainty must be given",
    )
    yield (
        "a hop that starts elsewhere",
        changed(lambda i: i["paths"][0]["hops"][0].update({"from": i["paths"][0]["target"]})),
        "does not start at the entry",
    )
    yield (
        "an unknown condition",
        changed(lambda i: i["conditions"][0].update(condition="runtime.haunted")),
        "unknown resource or condition",
    )
    yield (
        "a path listed twice",
        changed(lambda i: i["paths"].append(dict(i["paths"][0], id="again"))),
        "a second path",
    )
    yield (
        "nothing that must not be reported",
        changed(lambda i: i.update(must_not_report=[])),
        "must_not_report is empty",
    )
    yield (
        "a runtime that is not an entry",
        changed(lambda i: i.update(entries=i["entries"][:1])),
        "every runtime and harness is an entry",
    )
    # What a dialect cannot show is said per dialect, with the reason, and never of both
    yield (
        "a condition that no dialect determines",
        changed(
            lambda i: i["conditions"][0].update(
                unknown_in={"cloudformation": "because", "terraform": "because"}
            )
        ),
        "unknown_in names some of cloudformation and terraform",
    )
    yield (
        "a condition that is unknown without a reason",
        changed(lambda i: i["conditions"][0].update(unknown_in={"terraform": " "})),
        "unknown_in names some of cloudformation and terraform",
    )
    yield (
        "a role finding in a dialect that is none",
        changed(lambda i: i["role_findings"][0].update(only_in={"pulumi": "because"})),
        "only_in names some of cloudformation and terraform",
    )
    yield (
        "a role finding with a key of its own",
        changed(lambda i: i["role_findings"][0].update(severity="high")),
        "may have only_in",
    )


def test_the_intent_check_refuses_a_broken_intent() -> None:
    assert not list(_intent_problems("shared_wildcard_role", _intent("shared_wildcard_role")))
    for label, broken, expected in _broken_intents():
        problems = list(_intent_problems("shared_wildcard_role", broken))
        assert any(expected in problem for problem in problems), (label, problems)


# -- The README ------------------------------------------------------------------------------


def _readme_sections() -> dict[str, str]:
    sections: dict[str, str] = {}
    current = None
    for line in README.read_text(encoding="utf-8").split("\n"):
        heading = re.fullmatch(r"## `?([a-z_]+)`?", line)
        if heading:
            current = heading.group(1)
            sections[current] = ""
        elif line.startswith("## "):
            current = None
        elif current is not None:
            sections[current] += line + "\n"
    return sections


def test_the_directories_here_are_the_known_ones() -> None:
    found = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir())
    assert found == sorted((*EXPECTED, *FORMS_WITHOUT_INTENT, *REFERENCE_FIXTURES))
    for name in REFERENCE_FIXTURES:
        assert not (FIXTURES / name / "intent.json").exists(), name
    for name in FORMS_WITHOUT_INTENT:
        assert not (FIXTURES / name / "intent.json").exists(), name


def test_the_readme_has_a_section_for_every_fixture_directory() -> None:
    described = set(_readme_sections())
    directories = {p.name for p in FIXTURES.iterdir() if p.is_dir()}
    assert sorted(directories - set(REFERENCE_FIXTURES) - described) == []
    assert not described & set(REFERENCE_FIXTURES)


def test_the_readme_describes_every_fixture_and_cites_its_facts() -> None:
    sections = _readme_sections()
    assert sorted(set(sections) & set(EXPECTED)) == sorted(EXPECTED)
    for name in EXPECTED:
        cited = set(re.findall(r"fact `([^`]+)`", sections[name]))
        assert cited == set(_intent(name)["mirrors"]), name


def test_the_readme_has_one_sentence_on_a_line() -> None:
    for number, line in enumerate(README.read_text(encoding="utf-8").split("\n"), start=1):
        assert not re.search(r"[.!?] +[A-Z]", line), f"line {number} holds two sentences"

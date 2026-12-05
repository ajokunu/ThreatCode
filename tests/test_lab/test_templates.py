"""The CloudFormation templates of the lab, checked against the vendored AWS data.

Every property name and every enum value in the templates must exist in the
vendored resource type schemas, every IAM action in the vendored IAM service
reference, and every name and tag must be what ``labkit/naming.py`` says. The
templates are never deployed by a test.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from labkit import costs, naming

from tests.test_lab.conftest import LAB_DIR
from threatcode.agentcore import facts, snapshots
from threatcode.parsers import detect_and_parse
from threatcode.parsers._yaml import load_yaml_documents
from threatcode.parsers.loading import node_budget, to_plain_tree

TEMPLATES = {variant: LAB_DIR / "cloudformation" / f"{variant}.yml" for variant in naming.VARIANTS}
RUN = "r1a"
NAMES = naming.Names(RUN)

# Properties whose value is a free-form JSON document; they are checked as IAM policies
POLICY_DOCUMENTS = {
    ("AWS::IAM::Role", "AssumeRolePolicyDocument"),
    ("AWS::IAM::Role", "Policies.*.PolicyDocument"),
    ("AWS::IAM::RolePolicy", "PolicyDocument"),
}
PSEUDO = {
    "AWS::AccountId": "123456789012",
    "AWS::Region": "us-west-2",
    "AWS::Partition": "aws",
    "AWS::URLSuffix": "amazonaws.com",
    "AWS::StackName": NAMES.stack,
}
# IAM services the snapshot does not hold. Their actions are pinned here instead, so that a
# misspelt one still fails a test. They are what AWS documents for a runtime's role.
UNVENDORED_ACTIONS = {
    "logs:DescribeLogStreams",
    "logs:CreateLogGroup",
    "logs:DescribeLogGroups",
    "logs:CreateLogStream",
    "logs:PutLogEvents",
    "xray:PutTraceSegments",
    "xray:PutTelemetryRecords",
    "xray:GetSamplingRules",
    "xray:GetSamplingTargets",
    "cloudwatch:PutMetricData",
}


def _load(variant: str) -> dict[str, Any]:
    path = TEMPLATES[variant]
    content = path.read_text(encoding="utf-8")
    documents = load_yaml_documents(content, source=str(path))
    assert len(documents) == 1
    template: dict[str, Any] = to_plain_tree(documents[0], max_nodes=node_budget(len(content)))
    return template


def _resources(variant: str) -> dict[str, dict[str, Any]]:
    resources: dict[str, dict[str, Any]] = _load(variant)["Resources"]
    return resources


def _is_intrinsic(value: object) -> bool:
    return (
        isinstance(value, dict)
        and len(value) == 1
        and next(iter(value))
        in ("Ref", "Fn::GetAtt", "Fn::Sub", "Fn::Join", "Fn::If", "Fn::Equals")
    )


def _walk(type_name: str, value: Any, path: str, problems: list[str]) -> None:
    """Check ``value`` at ``path`` of a resource of ``type_name`` against the vendored schema."""
    if (type_name, path) in POLICY_DOCUMENTS or _is_intrinsic(value):
        return
    if isinstance(value, dict):
        for key, item in value.items():
            named = f"{path}.{key}" if path else key
            mapped = f"{path}.*" if path else "*"
            if snapshots.has_property(type_name, named):
                _walk(type_name, item, named, problems)
            elif path and snapshots.has_property(type_name, mapped):
                _walk(type_name, item, mapped, problems)
            else:
                problems.append(f"{type_name}: the schema has no property {named}")
        return
    if isinstance(value, list):
        if not snapshots.has_property(type_name, f"{path}.*"):
            problems.append(f"{type_name}: {path} is a list in the template, not in the schema")
            return
        for item in value:
            _walk(type_name, item, f"{path}.*", problems)
        return
    match = snapshots.classify_enum_value(type_name, path, value)
    if match is snapshots.EnumMatch.UNKNOWN:
        allowed = snapshots.enum_values(type_name, path)
        problems.append(f"{type_name}: {path} = {value!r} is not one of {allowed}")


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_every_property_and_enum_value_exists_in_the_vendored_schemas(variant: str) -> None:
    problems: list[str] = []
    checked = 0
    for logical_id, resource in _resources(variant).items():
        type_name = resource["Type"]
        assert snapshots.has_resource_type(type_name), f"{logical_id}: {type_name} is not vendored"
        assert set(resource) <= {"Type", "Properties", "Condition", "DependsOn"}, logical_id
        properties = resource["Properties"]
        for required in snapshots.required_properties(type_name):
            if required not in properties:
                problems.append(f"{logical_id}: the required property {required} is missing")
        _walk(type_name, properties, "", problems)
        checked += 1
    assert problems == []
    assert checked == {"vulnerable": 14, "fixed": 13}[variant]


def test_the_walk_notices_a_wrong_property_and_a_wrong_enum_value() -> None:
    """The check above is not vacuous: it fails on a misspelling and on an unknown value."""
    runtime = _resources("vulnerable")["AgentARuntime"]["Properties"]
    problems: list[str] = []
    _walk("AWS::BedrockAgentCore::Runtime", {**runtime, "RolArn": "x"}, "", problems)
    _walk(
        "AWS::BedrockAgentCore::Runtime",
        {"NetworkConfiguration": {"NetworkMode": "SANDBOX", "NetworkModes": 1}},
        "",
        problems,
    )
    _walk(
        "AWS::BedrockAgentCore::CodeInterpreterCustom",
        {"NetworkConfiguration": {"NetworkMode": "OPEN"}},
        "",
        problems,
    )
    _walk("AWS::BedrockAgentCore::Runtime", {"ProtocolConfiguration": "GRPC"}, "", problems)
    assert len(problems) == 5, problems


def _resolve(value: Any, resources: dict[str, Any], run_id: str = RUN) -> str | None:
    """The text of a value whose only references are parameters and pseudo parameters."""
    parameters = {"RunId": run_id, "ImageTag": "v1", "DeployRuntimes": "true", **PSEUDO}
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and "Ref" in value:
        return parameters.get(value["Ref"])
    if isinstance(value, dict) and "Fn::Sub" in value and isinstance(value["Fn::Sub"], str):
        text: str = value["Fn::Sub"]
        for name in re.findall(r"\$\{([^}]+)\}", text):
            if name not in parameters:
                return None
            text = text.replace("${" + name + "}", parameters[name])
        return text
    return None


NAME_PROPERTIES = {
    "AWS::ECR::Repository": "RepositoryName",
    "AWS::BedrockAgentCore::Memory": "Name",
    "AWS::SecretsManager::Secret": "Name",
    "AWS::IAM::Role": "RoleName",
    "AWS::BedrockAgentCore::CodeInterpreterCustom": "Name",
    "AWS::BedrockAgentCore::Runtime": "AgentRuntimeName",
}
EXPECTED_NAMES = {
    "AgentARepository": NAMES.repository("agent_a"),
    "AgentBRepository": NAMES.repository("agent_b"),
    "AgentAMemory": NAMES.memory("agent_a"),
    "AgentBMemory": NAMES.memory("agent_b"),
    "InterpreterSecret": NAMES.interpreter_secret,
    "PassRoleSecret": NAMES.passrole_secret,
    "SharedAgentRole": NAMES.shared_role,
    "AgentARole": NAMES.agent_role("agent_a"),
    "AgentBRole": NAMES.agent_role("agent_b"),
    "InterpreterRole": NAMES.interpreter_role,
    "PassRoleTargetRole": NAMES.passrole_target_role,
    "Interpreter": NAMES.interpreter,
    "AgentARuntime": NAMES.runtime("agent_a"),
    "AgentBRuntime": NAMES.runtime("agent_b"),
}


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_names_and_tags_are_those_of_the_naming_module(variant: str) -> None:
    resources = _resources(variant)
    for logical_id, resource in resources.items():
        type_name = resource["Type"]
        properties = resource["Properties"]
        if type_name == "AWS::IAM::RolePolicy":
            continue  # an inline policy has no name of its own in AWS and no tags
        name = _resolve(properties[NAME_PROPERTIES[type_name]], resources)
        assert name == EXPECTED_NAMES[logical_id], logical_id
        assert naming.owns(name, RUN)
        tags = properties["Tags"]
        if isinstance(tags, list):
            found = {tag["Key"]: _resolve(tag["Value"], resources) for tag in tags}
        else:
            found = {key: _resolve(item, resources) for key, item in tags.items()}
        assert found == NAMES.tags, logical_id


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_names_fit_the_patterns_of_the_schemas_with_the_longest_run_id(variant: str) -> None:
    resources = _resources(variant)
    longest = "r" + "9" * 9
    for logical_id, resource in resources.items():
        type_name = resource["Type"]
        if type_name not in NAME_PROPERTIES:
            continue
        name = _resolve(resource["Properties"][NAME_PROPERTIES[type_name]], resources, longest)
        assert name is not None
        assert len(name) <= 48, (logical_id, name)
        info = snapshots.property_info(type_name, NAME_PROPERTIES[type_name])
        assert info is not None
        if info.pattern:
            assert re.fullmatch(info.pattern.strip("^$"), name), (logical_id, name, info.pattern)


def _references(value: Any) -> list[tuple[str, str | None]]:
    """Every (logical id, attribute) a value refers to; attribute None for Ref."""
    found: list[tuple[str, str | None]] = []
    if isinstance(value, dict):
        if "Ref" in value and len(value) == 1:
            found.append((value["Ref"], None))
        elif "Fn::GetAtt" in value and len(value) == 1:
            target = value["Fn::GetAtt"]
            logical_id, attribute = target if isinstance(target, list) else target.split(".", 1)
            found.append((logical_id, attribute))
        elif "Fn::Sub" in value and len(value) == 1 and isinstance(value["Fn::Sub"], str):
            for name in re.findall(r"\$\{([^}!]+)\}", value["Fn::Sub"]):
                logical_id, _, attribute = name.partition(".")
                found.append((logical_id, attribute or None))
        else:
            for item in value.values():
                found.extend(_references(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_references(item))
    return found


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_every_reference_has_a_target_and_every_attribute_exists(variant: str) -> None:
    template = _load(variant)
    resources = template["Resources"]
    parameters = set(template["Parameters"])
    conditional = {name for name, resource in resources.items() if "Condition" in resource}
    assert conditional >= {"AgentARuntime", "AgentBRuntime"}
    for name in conditional:
        assert resources[name]["Condition"] in template["Conditions"]
    for where, body in [*resources.items(), *template["Outputs"].items()]:
        for logical_id, attribute in _references(body):
            if logical_id in parameters or logical_id in PSEUDO:
                assert attribute is None
                continue
            assert logical_id in resources, f"{where} refers to {logical_id}, which does not exist"
            if attribute is not None:
                type_name = resources[logical_id]["Type"]
                assert attribute in snapshots.getatt_attributes(type_name), (where, attribute)
            if logical_id in conditional:
                # What refers to a conditional resource must carry the same condition
                assert body.get("Condition") == resources[logical_id]["Condition"], where


def _statements(resources: dict[str, Any], role: str) -> list[dict[str, Any]]:
    """Every identity statement of a role: its inline policies and its RolePolicy resources."""
    found: list[dict[str, Any]] = []
    for policy in resources[role]["Properties"].get("Policies", []):
        found.extend(policy["PolicyDocument"]["Statement"])
    for resource in resources.values():
        if resource["Type"] == "AWS::IAM::RolePolicy" and resource["Properties"]["RoleName"] == {
            "Ref": role
        }:
            found.extend(resource["Properties"]["PolicyDocument"]["Statement"])
    return found


def _actions(statement: dict[str, Any]) -> list[str]:
    actions = statement["Action"]
    return [actions] if isinstance(actions, str) else list(actions)


def _roles(resources: dict[str, Any]) -> list[str]:
    return [name for name, resource in resources.items() if resource["Type"] == "AWS::IAM::Role"]


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_every_iam_action_is_a_real_one(variant: str) -> None:
    resources = _resources(variant)
    checked = 0
    for role in _roles(resources):
        for statement in _statements(resources, role):
            assert statement["Effect"] == "Allow"
            assert statement["Sid"]
            for action in _actions(statement):
                assert "*" not in action, f"{role}: no action wildcard is needed in the lab"
                service = action.split(":", 1)[0]
                if service in snapshots.iam_services():
                    assert snapshots.is_known_action(action), f"{role}: unknown action {action}"
                else:
                    assert action in UNVENDORED_ACTIONS, f"{role}: {action} is not pinned"
                checked += 1
    assert checked > 30


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_every_role_trusts_agentcore_only_and_with_source_conditions(variant: str) -> None:
    resources = _resources(variant)
    for role in _roles(resources):
        document = resources[role]["Properties"]["AssumeRolePolicyDocument"]
        (statement,) = document["Statement"]
        assert statement["Principal"] == {"Service": "bedrock-agentcore.amazonaws.com"}
        assert statement["Action"] == "sts:AssumeRole"
        condition = statement["Condition"]
        assert condition["StringEquals"] == {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}
        assert "aws:SourceArn" in condition["ArnLike"]
        assert "ManagedPolicyArns" not in resources[role]["Properties"]


BOUNDARY_ARN = {
    "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/tc_aclab_permissions_boundary"
}


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_every_role_carries_the_permissions_boundary(variant: str) -> None:
    """The lab identity may only create roles with the boundary, so every role names it."""
    resources = _resources(variant)
    roles = _roles(resources)
    assert len(roles) == {"vulnerable": 3, "fixed": 4}[variant]
    for role in roles:
        assert resources[role]["Properties"]["PermissionsBoundary"] == BOUNDARY_ARN, role
    assert BOUNDARY_ARN["Fn::Sub"].endswith(f":policy/{naming.BOUNDARY_POLICY_NAME}")
    # The boundary is the administrator's: no template creates or changes a managed policy
    for resource in resources.values():
        assert resource["Type"] not in ("AWS::IAM::ManagedPolicy", "AWS::IAM::Policy")


def test_the_shared_role_carries_the_statements_the_fact_registry_records() -> None:
    resources = _resources("vulnerable")
    by_sid = {
        statement["Sid"]: statement for statement in _statements(resources, "SharedAgentRole")
    }
    fact = facts.fact("research.toolkit.original-statements")
    assert fact.verified
    recorded = {check.get("action") for check in fact.checks if check.kind == "iam-action"}
    assert len(recorded) == 11
    memory = by_sid["BedrockAgentCoreMemory"]
    assert set(_actions(memory)) == recorded
    assert memory["Resource"]["Fn::Sub"].endswith(":memory/*")
    assert by_sid["ECRImageAccess"]["Resource"]["Fn::Sub"].endswith(":repository/*")
    assert set(_actions(by_sid["ECRImageAccess"])) == {
        "ecr:BatchGetImage",
        "ecr:GetDownloadUrlForLayer",
    }
    runtime = by_sid["BedrockAgentCoreRuntime"]
    assert set(_actions(runtime)) == {
        "bedrock-agentcore:InvokeAgentRuntime",
        "bedrock-agentcore:InvokeAgentRuntimeForUser",
    }
    assert runtime["Resource"]["Fn::Sub"].endswith(":runtime/*")
    interpreter = by_sid["BedrockAgentCoreCodeInterpreter"]
    patterns = [resource["Fn::Sub"] for resource in interpreter["Resource"]]
    assert len(patterns) == 3
    assert [pattern.rsplit(":", 1)[-1] for pattern in patterns] == [
        "code-interpreter/*",
        "code-interpreter/*",
        "code-interpreter-custom/*",
    ]
    assert ":aws:code-interpreter/*" in patterns[0]
    assert {
        "bedrock-agentcore:StartCodeInterpreterSession",
        "bedrock-agentcore:InvokeCodeInterpreter",
    } <= set(_actions(interpreter))
    # The two runtimes share the role
    for runtime_id in ("AgentARuntime", "AgentBRuntime"):
        role_arn = resources[runtime_id]["Properties"]["RoleArn"]
        assert role_arn == {"Fn::GetAtt": ["SharedAgentRole", "Arn"]}


def test_the_lab_additions_reach_lab_resources_only() -> None:
    resources = _resources("vulnerable")
    by_sid = {
        statement["Sid"]: statement for statement in _statements(resources, "SharedAgentRole")
    }
    command = by_sid["LabRuntimeCommand"]
    assert _actions(command) == ["bedrock-agentcore:InvokeAgentRuntimeCommand"]
    targets = {target for target, _ in _references(command["Resource"])}
    assert targets == {"AgentARuntime", "AgentBRuntime"}
    assert all(
        "*" not in json.dumps(item) or "runtime-endpoint/*" in json.dumps(item)
        for item in command["Resource"]
    )
    pass_role = by_sid["LabPassRole"]
    assert _actions(pass_role) == ["iam:PassRole"]
    assert pass_role["Resource"] == {"Fn::GetAtt": ["PassRoleTargetRole", "Arn"]}
    assert pass_role["Condition"] == {
        "StringEquals": {"iam:PassedToService": "bedrock-agentcore.amazonaws.com"}
    }
    assert _actions(by_sid["LabCreateCodeInterpreter"]) == [
        "bedrock-agentcore:CreateCodeInterpreter"
    ]
    # No statement of any lab role invokes a model, reads a secret it does not own, or
    # touches IAM beyond the one PassRole
    for role in _roles(resources):
        for statement in _statements(resources, role):
            for action in _actions(statement):
                assert not action.startswith("bedrock:"), action
                assert action == "iam:PassRole" or not action.startswith("iam:"), action
    for role, secret in (
        ("InterpreterRole", "InterpreterSecret"),
        ("PassRoleTargetRole", "PassRoleSecret"),
    ):
        (statement,) = _statements(resources, role)
        assert _actions(statement) == ["secretsmanager:GetSecretValue"]
        assert statement["Resource"] == {"Ref": secret}


FIXED_WILDCARD_SIDS = {"LogGroupList", "Traces", "Metrics", "ECRTokenAccess"}
FORBIDDEN_IN_FIXED = (
    "bedrock-agentcore:InvokeAgentRuntime",
    "bedrock-agentcore:InvokeAgentRuntimeForUser",
    "bedrock-agentcore:InvokeAgentRuntimeCommand",
    "bedrock-agentcore:InvokeAgentRuntimeCommandShell",
    "bedrock-agentcore:StartCodeInterpreterSession",
    "bedrock-agentcore:InvokeCodeInterpreter",
    "bedrock-agentcore:CreateCodeInterpreter",
    "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
    "iam:PassRole",
    "secretsmanager:GetSecretValue",
)


def test_each_fixed_agent_role_is_scoped_by_reference_to_its_own_resources() -> None:
    resources = _resources("fixed")
    assert "SharedAgentRole" not in resources
    assert not [r for r in resources.values() if r["Type"] == "AWS::IAM::RolePolicy"]
    for letter, other in (("A", "B"), ("B", "A")):
        role = f"Agent{letter}Role"
        assert resources[f"Agent{letter}Runtime"]["Properties"]["RoleArn"] == {
            "Fn::GetAtt": [role, "Arn"]
        }
        statements = _statements(resources, role)
        by_sid = {statement["Sid"]: statement for statement in statements}
        assert by_sid["OwnImage"]["Resource"] == {"Fn::GetAtt": [f"Agent{letter}Repository", "Arn"]}
        assert by_sid["OwnMemory"]["Resource"] == {
            "Fn::GetAtt": [f"Agent{letter}Memory", "MemoryArn"]
        }
        for statement in statements:
            text = json.dumps(statement["Resource"])
            for action in _actions(statement):
                assert action not in FORBIDDEN_IN_FIXED, (role, action)
            # Nothing of the other agent, of the interpreter or of the pass-role role
            for foreign in (f"Agent{other}", "Interpreter", "PassRole", f"agent_{other.lower()}"):
                assert foreign not in text, (role, statement["Sid"], foreign)
            if statement["Sid"] in FIXED_WILDCARD_SIDS:
                continue
            if _is_intrinsic(statement["Resource"]) and "Fn::GetAtt" in statement["Resource"]:
                continue
            # What is left are the two log statements, narrowed to the agent's own log groups
            assert statement["Sid"] in ("LogGroups", "LogStreams")
            assert f"runtimes/tc_aclab_${{RunId}}_agent_{letter.lower()}-*" in text


def test_the_two_stacks_differ_in_the_agent_roles_only() -> None:
    """Applying the fixed template to a vulnerable stack must replace nothing but the roles."""
    vulnerable, fixed = _resources("vulnerable"), _resources("fixed")
    role_resources = {"SharedAgentRole", "SharedRoleRuntimeCommand", "SharedRolePassRoleCreate"}
    assert set(vulnerable) - set(fixed) == role_resources
    assert set(fixed) - set(vulnerable) == {"AgentARole", "AgentBRole"}
    for logical_id in set(vulnerable) & set(fixed):
        before, after = vulnerable[logical_id], fixed[logical_id]
        if logical_id in ("AgentARuntime", "AgentBRuntime"):
            before = {**before, "Properties": {**before["Properties"], "RoleArn": None}}
            after = {**after, "Properties": {**after["Properties"], "RoleArn": None}}
        assert before == after, logical_id
    assert _load("vulnerable")["Parameters"] == _load("fixed")["Parameters"]


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_the_stack_is_small_short_lived_and_holds_no_secret(variant: str) -> None:
    resources = _resources(variant)
    for runtime_id, letter in (("AgentARuntime", "a"), ("AgentBRuntime", "b")):
        properties = resources[runtime_id]["Properties"]
        assert properties["LifecycleConfiguration"] == {
            "IdleRuntimeSessionTimeout": 60,
            "MaxLifetime": 300,
        }
        assert properties["NetworkConfiguration"] == {"NetworkMode": "PUBLIC"}
        assert "AuthorizerConfiguration" not in properties  # IAM inbound auth
        environment = properties["EnvironmentVariables"]
        assert environment["TC_LAB_AGENT"] == f"agent_{letter}"
        assert environment["TC_LAB_MEMORY_ID"] == {
            "Fn::GetAtt": [f"Agent{letter.upper()}Memory", "MemoryId"]
        }
        image = properties["AgentRuntimeArtifact"]["ContainerConfiguration"]["ContainerUri"]
        assert image == {
            "Fn::Sub": f"${{Agent{letter.upper()}Repository.RepositoryUri}}:${{ImageTag}}"
        }
    for memory in ("AgentAMemory", "AgentBMemory"):
        assert resources[memory]["Properties"]["EventExpiryDuration"] == 7
        assert "MemoryStrategies" not in resources[memory]["Properties"]
    for repository in ("AgentARepository", "AgentBRepository"):
        properties = resources[repository]["Properties"]
        assert properties["EmptyOnDelete"] is True
        rules = json.loads(properties["LifecyclePolicy"]["LifecyclePolicyText"])["rules"]
        assert rules[0]["selection"]["countNumber"] == 1
    for secret in ("InterpreterSecret", "PassRoleSecret"):
        properties = resources[secret]["Properties"]
        assert "SecretString" not in properties and "GenerateSecretString" not in properties
    assert resources["Interpreter"]["Properties"]["ExecutionRoleArn"] == {
        "Fn::GetAtt": ["InterpreterRole", "Arn"]
    }
    # cloudformation deploy sends a template of up to 51,200 bytes without an S3 bucket
    assert TEMPLATES[variant].stat().st_size < 51_200


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_the_scanner_reads_the_template(variant: str) -> None:
    parsed = detect_and_parse(TEMPLATES[variant])
    types = sorted({resource.resource_type for resource in parsed.resources})
    # The type of the explicit type table, the same for a template and a plan
    assert "aws_bedrockagentcore_agent_runtime" in types
    assert len(parsed.resources) == len(_resources(variant))


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_the_printed_plan_names_what_the_template_creates(variant: str) -> None:
    resources = _resources(variant)
    in_template = {
        _resolve(resource["Properties"][NAME_PROPERTIES[resource["Type"]]], resources)
        for resource in resources.values()
        if resource["Type"] in NAME_PROPERTIES
    }
    planned = {
        name for item in costs.planned_resources(variant, NAMES.prefix) for name in item.names
    }
    assert planned == in_template
    text = costs.render_plan(variant, NAMES.prefix)
    for name in in_template:
        assert name is not None and name in text


def test_the_templates_only_differ_from_naming_in_nothing(tmp_path: Path) -> None:
    """The stack name the scripts use is not a resource name and has no underscore."""
    assert NAMES.stack == f"tc-aclab-{RUN}"
    assert re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,127}", NAMES.stack)
    with pytest.raises(naming.NamingError):
        naming.Names("R1")
    assert not naming.owns("tc_aclab_r1ab_agent_a", RUN)
    assert naming.owns("tc_aclab_r1a_agent_a-RtA0000000", RUN)
    assert naming.is_lab_name("tc_aclab_zz9_x") and not naming.is_lab_name("tc_aclab_agent")

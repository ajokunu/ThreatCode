"""The Terraform configurations of the lab, checked without running Terraform.

Terraform is never started by a test, so these checks are what stands between
the configurations and the first ``terraform validate`` on the user's machine:
they parse, they use only resource types and arguments that the documentation
of the pinned provider lists, their names and tags are those of
``labkit/naming.py``, and each role grants exactly what its CloudFormation twin
grants.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from labkit import naming

from tests.test_lab.conftest import LAB_DIR
from tests.test_lab.test_templates import _actions, _resources, _statements
from threatcode.agentcore import snapshots
from threatcode.parsers._hcl_adapter import load_attributes

TERRAFORM = LAB_DIR / "terraform"
FILES = ("versions.tf", "variables.tf", "main.tf", "outputs.tf")
PROVIDER_VERSION = "6.73.0"

# The arguments and blocks each resource type takes, as the documentation of
# hashicorp/aws 6.73.0 in the Terraform registry lists them (read 2026-11-21).
# Only what the lab uses is listed; a configuration that uses anything else fails here
# and has to be checked against the documentation again.
DOCUMENTED: dict[str, set[str]] = {
    "aws_ecr_repository": {
        "name",
        "force_delete",
        "image_tag_mutability",
        "image_scanning_configuration",
        "image_scanning_configuration.scan_on_push",
        "tags",
    },
    "aws_ecr_lifecycle_policy": {"repository", "policy"},
    "aws_bedrockagentcore_memory": {"name", "description", "event_expiry_duration", "tags"},
    "aws_secretsmanager_secret": {"name", "description", "recovery_window_in_days", "tags"},
    "aws_iam_role": {
        "name",
        "description",
        "max_session_duration",
        "permissions_boundary",
        "assume_role_policy",
        "tags",
    },
    "aws_iam_role_policy": {"name", "role", "policy"},
    "aws_bedrockagentcore_code_interpreter": {
        "name",
        "description",
        "execution_role_arn",
        "network_configuration",
        "network_configuration.network_mode",
        "tags",
        "depends_on",
    },
    "aws_bedrockagentcore_agent_runtime": {
        "agent_runtime_name",
        "description",
        "role_arn",
        "agent_runtime_artifact",
        "agent_runtime_artifact.container_configuration",
        "agent_runtime_artifact.container_configuration.container_uri",
        "network_configuration",
        "network_configuration.network_mode",
        "protocol_configuration",
        "protocol_configuration.server_protocol",
        "lifecycle_configuration",
        "lifecycle_configuration.idle_runtime_session_timeout",
        "lifecycle_configuration.max_lifetime",
        "environment_variables",
        "tags",
        "depends_on",
    },
}
# Attributes other resources read, also from the documentation of 6.73.0
EXPORTED: dict[str, set[str]] = {
    "aws_ecr_repository": {"arn", "name", "repository_url"},
    "aws_bedrockagentcore_memory": {"arn", "id"},
    "aws_secretsmanager_secret": {"arn"},
    "aws_iam_role": {"arn", "name"},
    "aws_iam_role_policy": set(),
    "aws_bedrockagentcore_code_interpreter": {"code_interpreter_arn", "code_interpreter_id"},
    "aws_bedrockagentcore_agent_runtime": {"agent_runtime_arn", "agent_runtime_id"},
}
MAP_ARGUMENTS = {"environment_variables", "tags"}
DATA_SOURCES = {"aws_caller_identity", "aws_partition", "aws_iam_policy_document"}


def _parse(variant: str, name: str) -> dict[str, Any]:
    """The file as ThreatCode's HCL reader hands it on, the same under python-hcl2 4.x and 8.x."""
    path = TERRAFORM / variant / name
    return load_attributes(path.read_text(encoding="utf-8"), name=str(path))


def _blocks(parsed: dict[str, Any], kind: str) -> dict[str, dict[str, Any]]:
    """``type.name`` to body, for resources or data sources."""
    found: dict[str, dict[str, Any]] = {}
    for block in parsed.get(kind, []):
        for type_name, named in block.items():
            for name, body in named.items():
                found[f"{type_name}.{name}"] = body
    return found


def _locals(variant: str) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for block in _parse(variant, "main.tf")["locals"]:
        merged.update(block)
    return merged


def _argument_paths(body: dict[str, Any], prefix: str = "") -> set[str]:
    paths: set[str] = set()
    for key, value in body.items():
        path = f"{prefix}{key}"
        paths.add(path)
        if key in MAP_ARGUMENTS or key == "depends_on":
            continue
        if isinstance(value, list) and value and all(isinstance(item, dict) for item in value):
            for item in value:
                paths |= _argument_paths(item, f"{path}.")
    return paths


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_every_file_parses_and_only_holds_what_is_expected(variant: str) -> None:
    assert sorted(path.name for path in (TERRAFORM / variant).iterdir()) == sorted(FILES)
    main = _parse(variant, "main.tf")
    assert set(main) == {"data", "locals", "resource"}
    assert {address.split(".")[0] for address in _blocks(main, "data")} == DATA_SOURCES
    text = "\n".join((TERRAFORM / variant / name).read_text(encoding="utf-8") for name in FILES)
    for forbidden in (
        "file(",
        "templatefile(",
        "provisioner",
        'module "',
        "backend ",
        "local-exec",
    ):
        assert forbidden not in text, forbidden
    assert set(_parse(variant, "variables.tf")) == {"variable"}
    assert set(_parse(variant, "outputs.tf")) == {"output"}


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_the_provider_is_pinned_and_takes_its_profile_from_a_variable_without_default(
    variant: str,
) -> None:
    versions = _parse(variant, "versions.tf")
    (terraform,) = versions["terraform"]
    (providers,) = terraform["required_providers"]
    assert providers == {"aws": {"source": "hashicorp/aws", "version": PROVIDER_VERSION}}
    (provider,) = versions["provider"]
    # Credentials come from the named profile only: no keys, no role, no endpoint here.
    # The one thing the provider adds to every resource is when the run is to be torn down by
    assert provider == {
        "aws": {
            "region": "${var.aws_region}",
            "profile": "${var.aws_profile}",
            "default_tags": [{"tags": {naming.EXPIRY_TAG_KEY: "${var.expires_utc}"}}],
        }
    }
    variables: dict[str, Any] = {}
    for block in _parse(variant, "variables.tf")["variable"]:
        variables.update(block)
    assert set(variables) == {"aws_profile", "aws_region", "run_id", "image_tag", "expires_utc"}
    for name in ("aws_profile", "aws_region", "run_id", "expires_utc"):
        assert "default" not in variables[name], f"{name} must have no default"
        assert variables[name]["validation"], name
    # The deploy and the teardown pass every variable that has no default
    from labkit import teardown

    from tests.test_lab.conftest import settings_for

    passed = teardown.terraform_variables(settings_for(), "v1", "2026-11-22T20:00:00Z")
    assert passed[0::2] == ["-var"] * 5
    assert {word.split("=", 1)[0] for word in passed[1::2]} == set(variables)
    assert re.fullmatch(
        variables["expires_utc"]["validation"][0]["condition"]
        .split('regex("', 1)[1]
        .split('"', 1)[0],
        "2026-11-22T20:00:00Z",
    )
    assert variables["image_tag"]["default"] == "v1"
    assert '!= "default"' in variables["aws_profile"]["validation"][0]["condition"]
    assert naming.RUN_ID_PATTERN in variables["run_id"]["validation"][0]["condition"]


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_only_documented_resource_types_and_arguments_are_used(variant: str) -> None:
    resources = _blocks(_parse(variant, "main.tf"), "resource")
    assert len(resources) == {"vulnerable": 20, "fixed": 21}[variant]
    for address, body in resources.items():
        type_name = address.split(".")[0]
        assert type_name in DOCUMENTED, f"{address}: not checked against the provider documentation"
        unknown = _argument_paths(body) - DOCUMENTED[type_name]
        assert not unknown, f"{address}: undocumented arguments {sorted(unknown)}"
    text = (TERRAFORM / variant / "main.tf").read_text(encoding="utf-8")
    text += (TERRAFORM / variant / "outputs.tf").read_text(encoding="utf-8")
    for type_name, name, attribute in re.findall(
        r"\b(aws_[a-z_]+)\.([a-z_]+)\.([a-z_]+)\b", text.replace("data.aws_", "data_aws_")
    ):
        assert f"{type_name}.{name}" in resources, f"{type_name}.{name} is referred to, not defined"
        assert attribute in EXPORTED[type_name], f"{type_name}.{name}.{attribute} is not exported"


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_values_are_ones_the_cloudformation_schemas_also_allow(variant: str) -> None:
    """Enum values are shared with CloudFormation, where the vendored schemas can check them."""
    resources = _blocks(_parse(variant, "main.tf"), "resource")
    for address, body in resources.items():
        if address.startswith("aws_bedrockagentcore_agent_runtime."):
            mode = body["network_configuration"][0]["network_mode"]
            protocol = body["protocol_configuration"][0]["server_protocol"]
            runtime = "AWS::BedrockAgentCore::Runtime"
            assert mode in (
                snapshots.enum_values(runtime, "NetworkConfiguration.NetworkMode") or ()
            )
            assert protocol in (snapshots.enum_values(runtime, "ProtocolConfiguration") or ())
            assert body["lifecycle_configuration"] == [
                {"idle_runtime_session_timeout": 60, "max_lifetime": 300}
            ]
            assert "authorizer_configuration" not in body
        if address.startswith("aws_bedrockagentcore_code_interpreter."):
            mode = body["network_configuration"][0]["network_mode"]
            interpreter = "AWS::BedrockAgentCore::CodeInterpreterCustom"
            assert mode in (
                snapshots.enum_values(interpreter, "NetworkConfiguration.NetworkMode") or ()
            )
        if address.startswith("aws_ecr_repository."):
            assert body["force_delete"] is True
            assert body["image_tag_mutability"] in (
                snapshots.enum_values("AWS::ECR::Repository", "ImageTagMutability") or ()
            )
        if address.startswith("aws_secretsmanager_secret."):
            assert body["recovery_window_in_days"] == 0
        if address.startswith("aws_bedrockagentcore_memory."):
            assert body["event_expiry_duration"] == 7


EXPECTED_NAMES = {
    "aws_ecr_repository.agent_a": "agent_a",
    "aws_ecr_repository.agent_b": "agent_b",
    "aws_bedrockagentcore_memory.agent_a": "memory_a",
    "aws_bedrockagentcore_memory.agent_b": "memory_b",
    "aws_secretsmanager_secret.interpreter": "interpreter_secret",
    "aws_secretsmanager_secret.passrole": "passrole_secret",
    "aws_iam_role.shared": "shared_role",
    "aws_iam_role.agent_a": "agent_a_role",
    "aws_iam_role.agent_b": "agent_b_role",
    "aws_iam_role.interpreter": "interpreter_role",
    "aws_iam_role.passrole_target": "passrole_target_role",
    "aws_bedrockagentcore_code_interpreter.interpreter": "interpreter",
    "aws_bedrockagentcore_agent_runtime.agent_a": "agent_a",
    "aws_bedrockagentcore_agent_runtime.agent_b": "agent_b",
}
UNTAGGED_TYPES = {"aws_iam_role_policy", "aws_ecr_lifecycle_policy"}


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_names_and_tags_are_those_of_the_naming_module(variant: str) -> None:
    names = naming.Names("r1a")
    local_values = _locals(variant)
    assert local_values["prefix"] == "tc_aclab_${var.run_id}_"
    assert local_values["prefix"].replace("${var.run_id}", "r1a") == names.prefix
    assert local_values["tags"] == {
        naming.PROJECT_TAG_KEY: naming.PROJECT_TAG_VALUE,
        naming.RUN_TAG_KEY: "${var.run_id}",
    }
    resources = _blocks(_parse(variant, "main.tf"), "resource")
    named = 0
    for address, body in resources.items():
        type_name = address.split(".")[0]
        if type_name in UNTAGGED_TYPES:
            assert "tags" not in body
            continue
        assert body["tags"] == "${local.tags}", f"{address} is not tagged"
        name = body.get("agent_runtime_name", body.get("name"))
        assert name == "${local.prefix}" + EXPECTED_NAMES[address], address
        named += 1
    assert named == {"vulnerable": 12, "fixed": 13}[variant]


# ---------------------------------------------------------------------------
# Each role grants what its CloudFormation twin grants
# ---------------------------------------------------------------------------

ROLE_TWINS = {
    "SharedAgentRole": "aws_iam_role.shared",
    "AgentARole": "aws_iam_role.agent_a",
    "AgentBRole": "aws_iam_role.agent_b",
    "InterpreterRole": "aws_iam_role.interpreter",
    "PassRoleTargetRole": "aws_iam_role.passrole_target",
}
# CloudFormation reference to the Terraform expression that names the same thing
REFERENCE_TWINS = {
    "AgentARepository.Arn": "aws_ecr_repository.agent_a.arn",
    "AgentBRepository.Arn": "aws_ecr_repository.agent_b.arn",
    "AgentAMemory.MemoryArn": "aws_bedrockagentcore_memory.agent_a.arn",
    "AgentBMemory.MemoryArn": "aws_bedrockagentcore_memory.agent_b.arn",
    "AgentARuntime.AgentRuntimeArn": "aws_bedrockagentcore_agent_runtime.agent_a.agent_runtime_arn",
    "AgentBRuntime.AgentRuntimeArn": "aws_bedrockagentcore_agent_runtime.agent_b.agent_runtime_arn",
    "PassRoleTargetRole.Arn": "aws_iam_role.passrole_target.arn",
    "InterpreterSecret": "aws_secretsmanager_secret.interpreter.arn",
    "PassRoleSecret": "aws_secretsmanager_secret.passrole.arn",
}
ARN_PREFIXES = {
    "arn:${AWS::Partition}:bedrock-agentcore:${AWS::Region}:${AWS::AccountId}": "<agentcore>",
    "arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}": "<logs>",
    "arn:${AWS::Partition}:ecr:${AWS::Region}:${AWS::AccountId}": "<ecr>",
    "arn:${AWS::Partition}:bedrock-agentcore:${AWS::Region}:aws": "<agentcore-aws>",
    "${local.agentcore_arn}": "<agentcore>",
    "${local.logs_arn}": "<logs>",
    "${local.ecr_arn}": "<ecr>",
    "arn:${local.partition}:bedrock-agentcore:${var.aws_region}:aws": "<agentcore-aws>",
    "tc_aclab_${RunId}_": "<prefix>",
    "${local.prefix}": "<prefix>",
}


def _canonical(text: str) -> str:
    for before, after in ARN_PREFIXES.items():
        text = text.replace(before, after)
    for cloudformation, terraform in REFERENCE_TWINS.items():
        text = text.replace("${" + cloudformation + "}", f"<{terraform}>")
        text = text.replace("${" + terraform + "}", f"<{terraform}>")
    assert "${" not in text, f"not understood: {text}"
    return text


def _cloudformation_resource(value: Any) -> str:
    if isinstance(value, str):
        return _canonical(value)
    if "Fn::Sub" in value:
        return _canonical(value["Fn::Sub"])
    if "Fn::GetAtt" in value:
        return _canonical("${" + ".".join(value["Fn::GetAtt"]) + "}")
    return _canonical("${" + value["Ref"] + "}")


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _cloudformation_grants(variant: str, role: str) -> dict[str, tuple[Any, ...]]:
    grants = {}
    for statement in _statements(_resources(variant), role):
        condition = statement.get("Condition", {})
        conditions = sorted(
            (test, variable, str(value))
            for test, pairs in condition.items()
            for variable, value in pairs.items()
        )
        grants[statement["Sid"]] = (
            tuple(sorted(_actions(statement))),
            tuple(
                sorted(_cloudformation_resource(item) for item in _as_list(statement["Resource"]))
            ),
            tuple(conditions),
        )
    return grants


def _terraform_grants(variant: str, role: str) -> dict[str, tuple[Any, ...]]:
    main = _parse(variant, "main.tf")
    resources, data, local_values = (
        _blocks(main, "resource"),
        _blocks(main, "data"),
        _locals(variant),
    )
    grants = {}
    for address, body in resources.items():
        if not address.startswith("aws_iam_role_policy.") or body["role"] != "${" + role + ".name}":
            continue
        document = re.fullmatch(
            r"\$\{data\.(aws_iam_policy_document\.[a-z_]+)\.json\}", body["policy"]
        )
        assert document, address
        for statement in data[document.group(1)]["statement"]:
            actions = statement["actions"]
            if actions == "${local.memory_actions}":
                actions = local_values["memory_actions"]
            conditions = sorted(
                (item["test"], item["variable"], str(item["values"][0]))
                for item in statement.get("condition", [])
            )
            assert statement["effect"] == "Allow"
            grants[statement["sid"]] = (
                tuple(sorted(actions)),
                tuple(sorted(_canonical(item) for item in statement["resources"])),
                tuple(conditions),
            )
    return grants


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_each_role_grants_exactly_what_its_cloudformation_twin_grants(variant: str) -> None:
    cloudformation = _resources(variant)
    terraform = _blocks(_parse(variant, "main.tf"), "resource")
    roles = [
        name for name, resource in cloudformation.items() if resource["Type"] == "AWS::IAM::Role"
    ]
    assert {ROLE_TWINS[role] for role in roles} == {
        address for address in terraform if address.startswith("aws_iam_role.")
    }
    compared = 0
    for role in roles:
        expected = _cloudformation_grants(variant, role)
        found = _terraform_grants(variant, ROLE_TWINS[role])
        assert set(found) == set(expected), role
        for sid, grant in expected.items():
            assert found[sid] == grant, (role, sid)
            compared += 1
        twin = terraform[ROLE_TWINS[role]]
        assert twin["assume_role_policy"] == "${data.aws_iam_policy_document.agentcore_trust.json}"
    # 15 statements on the shared role, or 8 on each agent role, and one on each other role
    assert compared == {"vulnerable": 17, "fixed": 18}[variant]


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_every_role_carries_the_permissions_boundary_of_the_templates(variant: str) -> None:
    resources = _blocks(_parse(variant, "main.tf"), "resource")
    roles = [body for address, body in resources.items() if address.startswith("aws_iam_role.")]
    assert len(roles) == {"vulnerable": 3, "fixed": 4}[variant]
    for body in roles:
        assert body["permissions_boundary"] == "${local.boundary_arn}"
    boundary = _locals(variant)["boundary_arn"]
    assert boundary == (
        "arn:${local.partition}:iam::${local.account_id}:policy/" + naming.BOUNDARY_POLICY_NAME
    )
    # The CloudFormation templates name the same policy
    from tests.test_lab.test_templates import BOUNDARY_ARN

    assert BOUNDARY_ARN["Fn::Sub"].rsplit(":", 1)[-1] == boundary.rsplit(":", 1)[-1]
    # The boundary is the administrator's: the configuration creates no managed policy
    assert not [address for address in resources if address.startswith("aws_iam_policy")]


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_the_trust_policy_is_the_one_of_the_templates(variant: str) -> None:
    data = _blocks(_parse(variant, "main.tf"), "data")
    (statement,) = data["aws_iam_policy_document.agentcore_trust"]["statement"]
    assert statement["actions"] == ["sts:AssumeRole"]
    assert statement["principals"] == [
        {"type": "Service", "identifiers": ["bedrock-agentcore.amazonaws.com"]}
    ]
    conditions = {(item["test"], item["variable"]) for item in statement["condition"]}
    assert conditions == {("StringEquals", "aws:SourceAccount"), ("ArnLike", "aws:SourceArn")}


def test_the_two_configurations_share_every_address_but_the_agent_roles() -> None:
    """Applying the fixed configuration to the state of the vulnerable one changes roles only."""
    vulnerable = _blocks(_parse("vulnerable", "main.tf"), "resource")
    fixed = _blocks(_parse("fixed", "main.tf"), "resource")
    assert set(vulnerable) - set(fixed) == {
        "aws_iam_role.shared",
        "aws_iam_role_policy.shared_runtime_baseline",
        "aws_iam_role_policy.shared_starter_toolkit_original",
        "aws_iam_role_policy.shared_lab_runtime_command",
        "aws_iam_role_policy.shared_lab_pass_role_create",
    }
    assert set(fixed) - set(vulnerable) == {
        "aws_iam_role.agent_a",
        "aws_iam_role.agent_b",
        "aws_iam_role_policy.agent_a_runtime_baseline",
        "aws_iam_role_policy.agent_a_own_resources",
        "aws_iam_role_policy.agent_b_runtime_baseline",
        "aws_iam_role_policy.agent_b_own_resources",
    }
    for address in set(vulnerable) & set(fixed):
        before, after = dict(vulnerable[address]), dict(fixed[address])
        if address.startswith("aws_bedrockagentcore_agent_runtime."):
            for body in (before, after):
                body.pop("role_arn")
                body.pop("depends_on")
        assert before == after, address
    for name in ("versions.tf", "variables.tf"):
        one = (TERRAFORM / "vulnerable" / name).read_text(encoding="utf-8")
        other = (TERRAFORM / "fixed" / name).read_text(encoding="utf-8")
        assert one.replace("vulnerable", "fixed") == other


@pytest.mark.parametrize("variant", naming.VARIANTS)
def test_each_runtime_waits_for_the_policies_that_let_it_pull_its_image(variant: str) -> None:
    resources = _blocks(_parse(variant, "main.tf"), "resource")
    for letter in "ab":
        runtime = resources[f"aws_bedrockagentcore_agent_runtime.agent_{letter}"]
        role = re.fullmatch(r"\$\{(aws_iam_role\.[a-z_]+)\.arn\}", runtime["role_arn"])
        assert role
        waits_for = {entry.strip("${}") for entry in runtime["depends_on"]}
        policies_of_role = {
            address
            for address, body in resources.items()
            if address.startswith("aws_iam_role_policy.")
            and body["role"] == "${" + role.group(1) + ".name}"
            and "runtime_command" not in address  # that one refers to the runtimes themselves
            and "pass_role" not in address
        }
        assert waits_for == policies_of_role
        assert (
            runtime["agent_runtime_artifact"][0]["container_configuration"][0]["container_uri"]
            == f"${{aws_ecr_repository.agent_{letter}.repository_url}}:${{var.image_tag}}"
        )
        assert runtime["environment_variables"]["TC_LAB_AGENT"] == f"agent_{letter}"


def test_the_deploy_script_targets_addresses_that_exist() -> None:
    text = (LAB_DIR / "labkit" / "deploy.py").read_text(encoding="utf-8")
    targets = re.findall(r'"-target=([a-z_.]+)"', text)
    assert targets == ["aws_ecr_repository.agent_a", "aws_ecr_repository.agent_b"]
    for variant in naming.VARIANTS:
        resources = _blocks(_parse(variant, "main.tf"), "resource")
        assert set(targets) <= set(resources)
        outputs: dict[str, Any] = {}
        for block in _parse(variant, "outputs.tf")["output"]:
            outputs.update(block)
        assert outputs["variant"]["value"] == variant


def test_no_file_of_the_lab_is_written_into_by_terraform(tmp_path: Path) -> None:
    """The configurations hold no state, no lock file and no plan: those live outside git."""
    for path in TERRAFORM.rglob("*"):
        assert path.is_dir() or path.suffix == ".tf", path
    ignored = (LAB_DIR / ".gitignore").read_text(encoding="utf-8")
    for pattern in (".terraform/", "*.tfstate", "*.tfplan"):
        assert pattern in ignored

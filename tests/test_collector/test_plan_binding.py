"""Which shapes of a no-op plan without ``configuration`` bind (step 1 of the collector plan).

The collector (``plans/step-13-agentcore-collector.md``) turns the answers of read calls
into a Terraform plan over deployed infrastructure and hands it to the plan parser. Such
a plan has every value as known text and no ``configuration``: nothing was written in
HCL, so no expression records what it reads. Every plan here is built by hand in that
shape: every instance is ``no-op`` with ``before`` equal to ``after``, carries an
``after_unknown`` (a mark on each attribute the converter would not fill), and is in the
prior state; there is no data source and no ``configuration``. The addresses are the
ones a converter would make from AWS names, not the fixture's, so every comparison goes
through an address map.

Each plan is the deployed form of a fixture of ``tests/fixtures/agentcore``. What is
compared with the scan of the fixture's Terraform form, under the address map: the path
findings (rule, entry, target and hops), the AgentCore conditions, the unscoped-grant
findings and what was not evaluated. Certainty is held apart. The Terraform forms of
``shared_wildcard_role``, ``anonymous_gateway`` and ``lambda_target_modify`` are plans
that create the stack, in which every ARN is unknown and every path conditional; in a
plan over the deployed stack every value is known, so certainty is held to the
CloudFormation form of the same fixture, in which ARNs are anchored too (definite).

What binds without ``configuration`` (the tests below say it one shape at a time):

- Everything the IAM role assembly and the access analysis read: an inline policy on the
  role, an ``aws_iam_role_policy`` whose ``role`` is the role's name, a customer managed
  ``aws_iam_policy`` named in ``managed_policy_arns`` or by an
  ``aws_iam_role_policy_attachment`` whose ``role`` is the name, an AWS managed ARN in
  ``managed_policy_arns`` (vendored: by the ARN alone; not vendored: with an
  ``aws_iam_policy`` that holds the document), the role an AgentCore resource or a Lambda
  function names by ARN text, and the ARNs a policy names. One character of the linking
  text changed unbinds each.
- Not the reference facts of the AgentCore normalizer (``tc_facts`` derivations made
  with ``_refers``: ``attached_to`` of a resource policy, ``gateway`` and
  ``lambda_function`` of a gateway target, ``runtime`` of an endpoint). For a known
  value ``normalize._View.literal_reads`` decides which node it names by what the
  expression reads, which only ``configuration`` records; a value that reads nothing
  names no node, so the fact is unknown and a rule that needs it does not fire. The
  smallest shape that binds is a ``configuration`` that lists, for that one argument,
  only the references (``<address>.<attribute>`` and ``<address>``) of the node whose
  text the value is; the text then has to be equal as well.
- The own resources of an entry. The environment map, a runtime's container URI and a
  memory's name are what name an agent's own memory and repository by text. The
  collector drops the map, and the plan's keep-list holds neither of the other two:
  with them unknown, each agent reaches its own memory and repository by a path that
  is reported as definite.

Only the AgentCore findings are compared. The trust-boundary findings of the older rules
come from the graph's reference edges, which a plan without ``configuration`` lacks.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from threatcode.agentcore import tc_facts
from threatcode.agentcore.normalize import TC_KEY
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import ThreatReport
from threatcode.models.threat import PATH_RULE_PREFIX, UNSCOPED_GRANT_RULE_PREFIX
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_plan import TerraformPlanParser
from threatcode.values import is_unknown

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"
ACCOUNT = "123456789012"
REGION = "us-east-1"
AGENTCORE = f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:"
ROLES = f"arn:aws:iam::{ACCOUNT}:role/"
ECR_HOST = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com"
PROVIDER = "registry.terraform.io/hashicorp/aws"
AGENTCORE_RULE = "AGENTCORE_"
UNKNOWN = True

Json = dict[str, Any]


# -- The plan builder -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Instance:
    """One managed instance of a no-op plan: its known values and its unknown marks."""

    address: str
    values: Mapping[str, Any]
    unknown: Mapping[str, Any] = field(default_factory=dict)


def noop_plan(instances: Iterable[Instance], configuration: Json | None = None) -> Json:
    """A plan over deployed infrastructure that changes nothing, as a converter writes it."""
    planned: list[Json] = []
    changes: list[Json] = []
    state: list[Json] = []
    for instance in instances:
        kind, name = instance.address.split(".", 1)
        head = {
            "address": instance.address,
            "mode": "managed",
            "type": kind,
            "name": name,
            "provider_name": PROVIDER,
        }
        values = dict(instance.values)
        stored = {**head, "schema_version": 0, "values": values, "sensitive_values": {}}
        planned.append(copy.deepcopy(stored))
        state.append(copy.deepcopy(stored))
        change = {
            "actions": ["no-op"],
            "before": copy.deepcopy(values),
            "after": copy.deepcopy(values),
            "after_unknown": copy.deepcopy(dict(instance.unknown)),
            "before_sensitive": {},
            "after_sensitive": {},
        }
        changes.append({**head, "change": change})
    plan: Json = {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "planned_values": {"root_module": {"resources": planned}},
        "resource_changes": changes,
        "prior_state": {
            "format_version": "1.0",
            "terraform_version": "1.14.0",
            "values": {"root_module": {"resources": state}},
        },
        "applyable": False,
        "complete": True,
        "errored": False,
    }
    if configuration is not None:
        plan["configuration"] = configuration
    return plan


def references(address: str, expressions: Json) -> Json:
    """The smallest ``configuration``: one resource with only the expressions given."""
    kind, name = address.split(".", 1)
    return {
        "root_module": {
            "resources": [
                {
                    "address": address,
                    "mode": "managed",
                    "type": kind,
                    "name": name,
                    "provider_config_key": "aws",
                    "expressions": expressions,
                    "schema_version": 0,
                }
            ]
        }
    }


def reads(address: str, attribute: str) -> Json:
    """The expression of an argument that reads one attribute of one resource."""
    return {"references": [f"{address}.{attribute}", address]}


def with_values(instances: Sequence[Instance], address: str, **values: Any) -> list[Instance]:
    """The instances with some values of one replaced."""
    found = [item for item in instances if item.address == address]
    assert len(found) == 1, address
    return [
        Instance(item.address, {**item.values, **values}, item.unknown)
        if item.address == address
        else item
        for item in instances
    ]


def without(instances: Sequence[Instance], *addresses: str) -> list[Instance]:
    assert set(addresses) <= {item.address for item in instances}
    return [item for item in instances if item.address not in addresses]


# -- What a scan reports --------------------------------------------------------------------------

Hop = tuple[str, str, str, str]
PathKey = tuple[str, str, str, tuple[Hop, ...]]


@dataclass(frozen=True)
class Outcome:
    """What the access analysis and the AgentCore rules report, under an address map."""

    paths: Mapping[PathKey, str]
    """Each path finding (rule, entry, target, hops) with its certainty."""
    unscoped: Mapping[tuple[str, str], str]
    """Each unscoped-grant finding (rule, role) with its certainty."""
    conditions: frozenset[tuple[str, str]]
    """Each other AgentCore finding: rule and resource."""
    not_evaluable: frozenset[tuple[str, str]]
    """Each entry of what was not evaluated: address and reason."""

    def identity(self) -> tuple[frozenset[Any], ...]:
        """Everything but the certainties."""
        return (
            frozenset(self.paths),
            frozenset(self.unscoped),
            self.conditions,
            self.not_evaluable,
        )


def outcome(report: ThreatReport, names: Mapping[str, str] | None = None) -> Outcome:
    known = names or {}

    def name(address: str) -> str:
        return known.get(address, address)

    paths: dict[PathKey, str] = {}
    unscoped: dict[tuple[str, str], str] = {}
    conditions: set[tuple[str, str]] = set()
    for threat in report.threats:
        if threat.agent_path is not None:
            assert threat.rule_id.startswith(PATH_RULE_PREFIX)
            hops = tuple(
                (name(hop.source), name(hop.destination), hop.kind.value, hop.capability)
                for hop in threat.agent_path.hops
            )
            key = (
                threat.rule_id,
                name(threat.agent_path.entry),
                name(threat.agent_path.target),
                hops,
            )
            paths[key] = threat.agent_path.certainty.value
        elif threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX):
            unscoped[threat.rule_id, name(threat.resource_address)] = str(
                threat.metadata["certainty"]
            )
        elif threat.rule_id.startswith(AGENTCORE_RULE):
            conditions.add((threat.rule_id, name(threat.resource_address)))
    return Outcome(
        paths=paths,
        unscoped=unscoped,
        conditions=frozenset(conditions),
        not_evaluable=frozenset(
            (name(item.address), item.reason.value) for item in report.not_evaluable
        ),
    )


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    """One engine for the module: loading the built-in rules is most of a scan's cost."""
    return HybridEngine()


def scan(engine: HybridEngine, plan: Json) -> ThreatReport:
    graph = InfraGraph.from_parsed(TerraformPlanParser().parse(plan))
    return engine.analyze(graph, input_file="plan.json")


def graph_of(plan: Json) -> InfraGraph:
    return InfraGraph.from_parsed(TerraformPlanParser().parse(plan))


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def terraform_form(engine: HybridEngine, fixture: str, plan: str = "plan.json") -> Outcome:
    """The scan of a fixture's Terraform form, by the fixture's own addresses."""
    return outcome(scan(engine, _json(FIXTURES / fixture / plan)))


def cloudformation_certainties(engine: HybridEngine, fixture: str) -> Outcome:
    """The scan of a fixture's ``template.json``, by its Terraform addresses (the intent's map)."""
    intent = _json(FIXTURES / fixture / "intent.json")
    names = {item["json"]: item["terraform"] for item in intent["addresses"].values()}
    graph = InfraGraph.from_parsed(
        CloudFormationParser().parse(_json(FIXTURES / fixture / "template.json"))
    )
    return outcome(engine.analyze(graph, input_file="template.json"), names)


def facts_of(plan: Json, address: str) -> Mapping[str, Any]:
    node = graph_of(plan).get_node(address)
    assert node is not None, address
    facts = node.properties.get(TC_KEY)
    assert isinstance(facts, dict)
    return facts


# -- Values as AWS holds them ---------------------------------------------------------------------


def _document(*statements: Json) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


TRUST = _document(
    {
        "Sid": "AssumeRolePolicy",
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {
            "StringEquals": {"aws:SourceAccount": ACCOUNT},
            "ArnLike": {"aws:SourceArn": f"{AGENTCORE}*"},
        },
    }
)
LAMBDA_TRUST = _document(
    {
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }
)


def role(
    address: str,
    name: str,
    *,
    trust: str = TRUST,
    inline: Sequence[tuple[str, str]] = (),
    managed: Sequence[str] = (),
) -> Instance:
    return Instance(
        address,
        {
            "name": name,
            "id": name,
            "arn": ROLES + name,
            "path": "/",
            "unique_id": f"AROA{name.upper().replace('-', '')[:16]:0<17}",
            "assume_role_policy": trust,
            "permissions_boundary": None,
            "inline_policy": [{"name": policy, "policy": text} for policy, text in inline],
            "managed_policy_arns": list(managed),
        },
    )


def role_policy(address: str, role_name: str, name: str, document: str) -> Instance:
    return Instance(
        address, {"id": f"{role_name}:{name}", "name": name, "role": role_name, "policy": document}
    )


def managed_policy(address: str, arn: str, document: str) -> Instance:
    name = arn.rsplit("/", 1)[1]
    return Instance(
        address,
        {
            "arn": arn,
            "id": arn,
            "name": name,
            "path": "/",
            "policy": document,
            "policy_id": "ANPAEXAMPLE0001",
        },
    )


def attachment(address: str, role_name: str, arn: str) -> Instance:
    return Instance(
        address,
        {"id": f"{role_name}-20261001000000000000000001", "role": role_name, "policy_arn": arn},
    )


def secret(address: str, name: str, suffix: str) -> Instance:
    arn = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:{name}-{suffix}"
    return Instance(
        address, {"name": name, "arn": arn, "id": arn, "kms_key_id": None, "policy": None}
    )


def repository(address: str, name: str) -> Instance:
    return Instance(
        address,
        {
            "name": name,
            "id": name,
            "arn": f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{name}",
            "registry_id": ACCOUNT,
            "repository_url": f"{ECR_HOST}/{name}",
        },
    )


def memory(address: str, name: str, suffix: str) -> Instance:
    memory_id = f"{name}-{suffix}"
    return Instance(
        address,
        {
            "name": name,
            "id": memory_id,
            "arn": f"{AGENTCORE}memory/{memory_id}",
            "encryption_key_arn": None,
            "memory_execution_role_arn": None,
        },
    )


def runtime(
    address: str,
    name: str,
    suffix: str,
    role_name: str,
    image: str,
    environment: Mapping[str, str] | None,
) -> Instance:
    """A runtime; ``environment`` None is the map the collector drops, marked unknown."""
    runtime_id = f"{name}-{suffix}"
    values: Json = {
        "agent_runtime_name": name,
        "agent_runtime_id": runtime_id,
        "agent_runtime_arn": f"{AGENTCORE}runtime/{runtime_id}",
        "agent_runtime_version": "1",
        "role_arn": ROLES + role_name,
        "authorizer_configuration": [],
        "network_configuration": [{"network_mode": "PUBLIC", "network_mode_config": []}],
        "protocol_configuration": [],
        "agent_runtime_artifact": [
            {"code_configuration": [], "container_configuration": [{"container_uri": image}]}
        ],
    }
    unknown: Json = {}
    if environment is None:
        unknown["environment_variables"] = UNKNOWN
    else:
        values["environment_variables"] = dict(environment)
    return Instance(address, values, unknown)


def runtime_arn(instances: Sequence[Instance], address: str) -> str:
    (found,) = (item for item in instances if item.address == address)
    return str(found.values["agent_runtime_arn"])


# -- shared_wildcard_role -------------------------------------------------------------------------

SHARED = "shared_wildcard_role"
SHARED_ROLE = "agents-shared-runtime"
SHARED_POLICY = "agents-shared-access"
INTERPRETER_ROLE = "reports-interpreter"
INTERPRETER_POLICY = "read-warehouse-credentials"
CUSTOMER_POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/{SHARED_POLICY}"
# Not in the vendored snapshot nor in its index: what GetPolicyVersion would answer
UNVENDORED_AWS_ARN = "arn:aws:iam::aws:policy/ExampleAgentCoreSharedAccess"
# In the index without a Deny and not vendored: the input's document must decide
INDEXED_AWS_ARN = "arn:aws:iam::aws:policy/AWSSecretsManagerClientReadOnlyAccess"
VENDORED_PULL_ARN = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryPullOnly"
WAREHOUSE = secret(
    "aws_secretsmanager_secret.analytics_warehouse_credentials",
    "analytics/warehouse-credentials",
    "Ab12Cd",
)

SHARED_NAMES: Mapping[str, str] = {
    "aws_ecr_repository.agents_billing": "aws_ecr_repository.billing",
    "aws_ecr_repository.agents_support": "aws_ecr_repository.support",
    "aws_bedrockagentcore_memory.billing_memory": "aws_bedrockagentcore_memory.billing",
    "aws_bedrockagentcore_memory.support_memory": "aws_bedrockagentcore_memory.support",
    "aws_iam_role.agents_shared_runtime": "aws_iam_role.agent",
    "aws_iam_role.reports_interpreter": "aws_iam_role.reports_interpreter",
    "aws_iam_role_policy.agents_shared_runtime__agents_shared_access": "aws_iam_role_policy.agent",
    "aws_iam_role_policy.reports_interpreter__read_warehouse_credentials": (
        "aws_iam_role_policy.reports_interpreter"
    ),
    WAREHOUSE.address: "aws_secretsmanager_secret.warehouse",
    "aws_bedrockagentcore_code_interpreter.reports_interpreter": (
        "aws_bedrockagentcore_code_interpreter.reports"
    ),
    "aws_bedrockagentcore_agent_runtime.billing_agent": (
        "aws_bedrockagentcore_agent_runtime.billing"
    ),
    "aws_bedrockagentcore_agent_runtime.support_agent": (
        "aws_bedrockagentcore_agent_runtime.support"
    ),
}


def _shared_statements() -> list[Json]:
    """The shared role's statements, as the fixture's plan states its policy."""
    plan = _json(FIXTURES / SHARED / "plan.json")
    (change,) = (
        item["change"]
        for item in plan["resource_changes"]
        if item["address"] == "aws_iam_role_policy.agent"
    )
    statements: list[Json] = json.loads(change["after"]["policy"])["Statement"]
    return statements


SHARED_DOCUMENT = _document(*_shared_statements())
INTERPRETER_DOCUMENT = _document(
    {
        "Sid": "ReadWarehouseCredentials",
        "Effect": "Allow",
        "Action": "secretsmanager:GetSecretValue",
        "Resource": WAREHOUSE.values["arn"],
    }
)

# How the shared role holds its policy: each is one way a converter can write what
# GetAccountAuthorizationDetails answers. The interpreter's role always holds its own
# as an aws_iam_role_policy.
SHAPES = (
    "inline_policy",
    "role_policy",
    "inline_policy_and_role_policy",
    "customer_managed_by_list",
    "customer_managed_by_attachment",
    "aws_managed_with_document",
    "aws_managed_indexed_with_document",
)


def shared_stack(shape: str, *, environment_by_name: bool = True) -> list[Instance]:
    """The deployed stack of shared_wildcard_role, with the shared role's policy in ``shape``."""
    inline: list[tuple[str, str]] = []
    managed: list[str] = []
    holders: list[Instance] = []
    if shape in ("inline_policy", "inline_policy_and_role_policy"):
        inline.append((SHARED_POLICY, SHARED_DOCUMENT))
    if shape in ("role_policy", "inline_policy_and_role_policy"):
        holders.append(
            role_policy(
                "aws_iam_role_policy.agents_shared_runtime__agents_shared_access",
                SHARED_ROLE,
                SHARED_POLICY,
                SHARED_DOCUMENT,
            )
        )
    if shape == "customer_managed_by_list":
        managed.append(CUSTOMER_POLICY_ARN)
        holders.append(
            managed_policy(
                "aws_iam_policy.agents_shared_access", CUSTOMER_POLICY_ARN, SHARED_DOCUMENT
            )
        )
    if shape == "customer_managed_by_attachment":
        holders.append(
            managed_policy(
                "aws_iam_policy.agents_shared_access", CUSTOMER_POLICY_ARN, SHARED_DOCUMENT
            )
        )
        holders.append(
            attachment(
                "aws_iam_role_policy_attachment.agents_shared_runtime__agents_shared_access",
                SHARED_ROLE,
                CUSTOMER_POLICY_ARN,
            )
        )
    if shape == "aws_managed_with_document":
        managed.append(UNVENDORED_AWS_ARN)
        holders.append(
            managed_policy(
                "aws_iam_policy.example_agentcore_shared_access",
                UNVENDORED_AWS_ARN,
                SHARED_DOCUMENT,
            )
        )
    if shape == "aws_managed_indexed_with_document":
        managed.append(INDEXED_AWS_ARN)
        holders.append(
            managed_policy(
                "aws_iam_policy.aws_secrets_manager_client_read_only_access",
                INDEXED_AWS_ARN,
                SHARED_DOCUMENT,
            )
        )
    assert shape in SHAPES, shape
    billing_env = {"MEMORY_ID": "billing_memory"} if environment_by_name else None
    support_env = {"MEMORY_ID": "support_memory"} if environment_by_name else None
    return [
        repository("aws_ecr_repository.agents_billing", "agents/billing"),
        repository("aws_ecr_repository.agents_support", "agents/support"),
        memory("aws_bedrockagentcore_memory.billing_memory", "billing_memory", "AbCdEf1234"),
        memory("aws_bedrockagentcore_memory.support_memory", "support_memory", "GhIjKl5678"),
        role("aws_iam_role.agents_shared_runtime", SHARED_ROLE, inline=inline, managed=managed),
        *holders,
        role("aws_iam_role.reports_interpreter", INTERPRETER_ROLE),
        role_policy(
            "aws_iam_role_policy.reports_interpreter__read_warehouse_credentials",
            INTERPRETER_ROLE,
            INTERPRETER_POLICY,
            INTERPRETER_DOCUMENT,
        ),
        WAREHOUSE,
        Instance(
            "aws_bedrockagentcore_code_interpreter.reports_interpreter",
            {
                "name": "reports_interpreter",
                "code_interpreter_id": "reports_interpreter-Mn0pQr7St8",
                "code_interpreter_arn": (
                    f"{AGENTCORE}code-interpreter-custom/reports_interpreter-Mn0pQr7St8"
                ),
                "execution_role_arn": ROLES + INTERPRETER_ROLE,
                "network_configuration": [{"network_mode": "SANDBOX", "vpc_config": []}],
            },
        ),
        runtime(
            "aws_bedrockagentcore_agent_runtime.billing_agent",
            "billing_agent",
            "Qw12Er34Ty",
            SHARED_ROLE,
            f"{ECR_HOST}/agents/billing:latest",
            billing_env,
        ),
        runtime(
            "aws_bedrockagentcore_agent_runtime.support_agent",
            "support_agent",
            "Ui56Op78As",
            SHARED_ROLE,
            f"{ECR_HOST}/agents/support:latest",
            support_env,
        ),
    ]


class TestSharedWildcardRole:
    """Ten paths through one shared role and an interpreter's role, every value known."""

    @pytest.mark.parametrize("shape", SHAPES)
    def test_every_shape_of_the_role_s_policy_binds_as_the_terraform_form_does(
        self, engine: HybridEngine, shape: str
    ) -> None:
        got = outcome(scan(engine, noop_plan(shared_stack(shape))), SHARED_NAMES)
        expected = terraform_form(engine, SHARED)
        assert got.identity() == expected.identity()
        assert len(got.paths) == 10

    @pytest.mark.parametrize("shape", SHAPES)
    def test_every_path_and_grant_is_as_certain_as_in_cloudformation(
        self, engine: HybridEngine, shape: str
    ) -> None:
        got = outcome(scan(engine, noop_plan(shared_stack(shape))), SHARED_NAMES)
        cloudformation = cloudformation_certainties(engine, SHARED)
        assert got.paths == cloudformation.paths
        assert got.unscoped == cloudformation.unscoped
        assert set(got.paths.values()) == {"definite"}
        # The Terraform form, a plan that creates the stack, proves none of them
        assert set(terraform_form(engine, SHARED).paths.values()) == {"conditional"}

    def test_a_vendored_aws_managed_policy_binds_by_its_arn_alone(
        self, engine: HybridEngine
    ) -> None:
        """The two ECR statements given by the vendored AmazonEC2ContainerRegistryPullOnly."""
        statements = [
            s for s in _shared_statements() if not str(s.get("Sid", "")).startswith("ECR")
        ]
        assert len(statements) == len(_shared_statements()) - 2
        instances = with_values(
            shared_stack("inline_policy"),
            "aws_iam_role.agents_shared_runtime",
            inline_policy=[{"name": SHARED_POLICY, "policy": _document(*statements)}],
            managed_policy_arns=[VENDORED_PULL_ARN],
        )
        got = outcome(scan(engine, noop_plan(instances)), SHARED_NAMES)
        expected = terraform_form(engine, SHARED)
        assert got.identity() == expected.identity()
        assert set(got.paths.values()) == {"definite"}

    @pytest.mark.parametrize(
        ("shape", "address", "attribute", "text", "left", "gap"),
        [
            (
                "role_policy",
                "aws_iam_role_policy.agents_shared_runtime__agents_shared_access",
                "role",
                SHARED_ROLE,
                set(),
                set(),
            ),
            (
                "customer_managed_by_list",
                "aws_iam_role.agents_shared_runtime",
                "managed_policy_arns",
                [CUSTOMER_POLICY_ARN],
                set(),
                {("aws_iam_role.agent", "managed_policy_unknown")},
            ),
            (
                "customer_managed_by_attachment",
                "aws_iam_role_policy_attachment.agents_shared_runtime__agents_shared_access",
                "role",
                SHARED_ROLE,
                set(),
                set(),
            ),
            (
                "customer_managed_by_attachment",
                "aws_iam_role_policy_attachment.agents_shared_runtime__agents_shared_access",
                "policy_arn",
                CUSTOMER_POLICY_ARN,
                set(),
                {("aws_iam_role.agent", "managed_policy_unknown")},
            ),
            (
                "aws_managed_with_document",
                "aws_iam_role.agents_shared_runtime",
                "managed_policy_arns",
                [UNVENDORED_AWS_ARN],
                set(),
                {("aws_iam_role.agent", "managed_policy_unknown")},
            ),
            (
                "inline_policy",
                "aws_bedrockagentcore_agent_runtime.billing_agent",
                "role_arn",
                ROLES + SHARED_ROLE,
                {"aws_bedrockagentcore_agent_runtime.support"},
                {("aws_bedrockagentcore_agent_runtime.billing", "role_not_in_input")},
            ),
        ],
    )
    def test_one_character_of_the_linking_text_unbinds_it(
        self,
        engine: HybridEngine,
        shape: str,
        address: str,
        attribute: str,
        text: str | list[str],
        left: set[str],
        gap: set[tuple[str, str]],
    ) -> None:
        """The binding is by the text: what it binds goes when the text names nothing.

        ``left`` are the entries that keep their paths, ``gap`` what is then reported as
        not evaluated: a policy ARN that names nothing is a visible gap, a holder whose
        role names nothing is about a role outside the input and adds nothing.
        """
        off = [item + "x" for item in text] if isinstance(text, list) else text + "x"
        instances = with_values(shared_stack(shape), address, **{attribute: off})
        got = outcome(scan(engine, noop_plan(instances)), SHARED_NAMES)
        bound = outcome(scan(engine, noop_plan(shared_stack(shape))), SHARED_NAMES)
        assert set(got.paths) < set(bound.paths)
        assert {entry for _, entry, _, _ in got.paths} == left
        assert {entry for _, entry, _, _ in set(bound.paths) - set(got.paths)} >= {
            "aws_bedrockagentcore_agent_runtime.billing"
        }
        assert got.not_evaluable == gap

    def test_with_the_environment_dropped_an_agent_reaches_its_own_memory(
        self, engine: HybridEngine
    ) -> None:
        """The collector drops the environment map: own memory is then not told.

        The fixture's agents name their memory in an environment variable; that is what
        makes it their own. With the map unknown, four more paths are reported, each from
        an agent to its own memory, and nothing else changes.
        """
        plan = noop_plan(shared_stack("inline_policy", environment_by_name=False))
        got = outcome(scan(engine, plan), SHARED_NAMES)
        expected = terraform_form(engine, SHARED)
        extra = set(got.paths) - set(expected.paths)
        assert not set(expected.paths) - set(got.paths)
        assert {(rule, entry, target) for rule, entry, target, _ in extra} == {
            (
                rule,
                f"aws_bedrockagentcore_agent_runtime.{agent}",
                f"aws_bedrockagentcore_memory.{agent}",
            )
            for rule in ("AGENTCORE_PATH_MEMORY_READ", "AGENTCORE_PATH_MEMORY_WRITE")
            for agent in ("billing", "support")
        }
        assert got.identity()[1:] == expected.identity()[1:]
        # Unknown, never "no secret"
        facts = facts_of(plan, "aws_bedrockagentcore_agent_runtime.billing_agent")
        assert is_unknown(facts["has_literal_secret_env"])

    def test_with_the_image_and_memory_names_dropped_too_six_own_paths_are_added(
        self, engine: HybridEngine
    ) -> None:
        """The keep-list of the plan keeps no container URI of a runtime, no memory name.

        Both are what names an agent's own repository and memory by text
        (``access_adapters.ENTRY_CONFIGURATION`` and ``NAMED_ID_PROPERTIES``), which the
        fact table does not list. Marked unknown, each agent reaches its own repository
        and memory by a path, and nothing else changes. Each path is conditional, under
        a ``not_own`` assumption: the memory's name, known only after apply, could be the
        text its ``MEMORY_ID`` holds (ACCESS-15), and the container URI, known only after
        apply with no reference, could name the repository (ACCESS-16), so whether either
        is the agent's own cannot be told.
        """
        plan = noop_plan(keep_list_faithful(shared_stack("inline_policy")))
        got = outcome(scan(engine, plan), SHARED_NAMES)
        expected = terraform_form(engine, SHARED)
        assert not set(expected.paths) - set(got.paths)
        extra = {key: got.paths[key] for key in set(got.paths) - set(expected.paths)}
        assert {(rule, entry, target) for rule, entry, target, _ in extra} == {
            (rule, f"aws_bedrockagentcore_agent_runtime.{agent}", f"{prefix}.{agent}")
            for rule, prefix in (
                ("AGENTCORE_PATH_IMAGE_PULL", "aws_ecr_repository"),
                ("AGENTCORE_PATH_MEMORY_READ", "aws_bedrockagentcore_memory"),
                ("AGENTCORE_PATH_MEMORY_WRITE", "aws_bedrockagentcore_memory"),
            )
            for agent in ("billing", "support")
        }
        assert set(extra.values()) == {"conditional"}
        assert got.identity()[1:] == expected.identity()[1:]


def keep_list_faithful(instances: Sequence[Instance]) -> list[Instance]:
    """The instances with a runtime's container URI and a memory's name marked unknown."""
    faithful: list[Instance] = []
    for item in instances:
        values, unknown = dict(item.values), dict(item.unknown)
        if item.address.startswith("aws_bedrockagentcore_agent_runtime."):
            values["agent_runtime_artifact"] = [
                {"code_configuration": [], "container_configuration": [{}]}
            ]
            unknown["agent_runtime_artifact"] = [
                {"container_configuration": [{"container_uri": UNKNOWN}]}
            ]
        if item.address.startswith("aws_bedrockagentcore_memory."):
            del values["name"]
            unknown["name"] = UNKNOWN
        faithful.append(Instance(item.address, values, unknown))
    return faithful


# -- deployed_stack: a resource policy names its runtime by ARN -----------------------------------

DEPLOYED = "deployed_stack"
LEDGER_POLICY = "aws_bedrockagentcore_resource_policy.ledger_agent"
LEDGER_RUNTIME = "aws_bedrockagentcore_agent_runtime.ledger_agent"
LEDGER_SECRET = secret(
    "aws_secretsmanager_secret.finance_ledger_credentials", "finance/ledger-credentials", "Q2v8Lm"
)

DEPLOYED_NAMES: Mapping[str, str] = {
    LEDGER_SECRET.address: "aws_secretsmanager_secret.ledger",
    "aws_iam_role.ledger_agent_runtime": "aws_iam_role.ledger",
    "aws_iam_role.ops_agent_runtime": "aws_iam_role.ops",
    "aws_iam_role_policy.ledger_agent_runtime__read_ledger_credentials": (
        "aws_iam_role_policy.ledger"
    ),
    "aws_iam_role_policy.ops_agent_runtime__ops_diagnostics": "aws_iam_role_policy.ops",
    LEDGER_RUNTIME: "aws_bedrockagentcore_agent_runtime.ledger",
    "aws_bedrockagentcore_agent_runtime.ops_agent": "aws_bedrockagentcore_agent_runtime.ops",
    LEDGER_POLICY: "aws_bedrockagentcore_resource_policy.ledger_open",
}


def deployed_stack() -> list[Instance]:
    """The stack of deployed_stack after its change: every value as AWS would answer."""
    ledger = runtime(
        LEDGER_RUNTIME,
        "ledger_agent",
        "Xq7Rz2Lm9P",
        "ledger-agent-runtime",
        f"{ECR_HOST}/agents/ledger:latest",
        None,
    )
    ledger_arn = str(ledger.values["agent_runtime_arn"])
    return [
        LEDGER_SECRET,
        role("aws_iam_role.ledger_agent_runtime", "ledger-agent-runtime"),
        role_policy(
            "aws_iam_role_policy.ledger_agent_runtime__read_ledger_credentials",
            "ledger-agent-runtime",
            "read-ledger-credentials",
            _document(
                {
                    "Sid": "ReadLedgerCredentials",
                    "Effect": "Allow",
                    "Action": "secretsmanager:GetSecretValue",
                    "Resource": LEDGER_SECRET.values["arn"],
                }
            ),
        ),
        ledger,
        role("aws_iam_role.ops_agent_runtime", "ops-agent-runtime"),
        role_policy(
            "aws_iam_role_policy.ops_agent_runtime__ops_diagnostics",
            "ops-agent-runtime",
            "ops-diagnostics",
            _document(
                {
                    "Sid": "RunCommandsInLedgerAgent",
                    "Effect": "Allow",
                    "Action": "bedrock-agentcore:InvokeAgentRuntimeCommand",
                    "Resource": [ledger_arn, f"{ledger_arn}/runtime-endpoint/*"],
                }
            ),
        ),
        runtime(
            "aws_bedrockagentcore_agent_runtime.ops_agent",
            "ops_agent",
            "Lp3Kj8Hg2F",
            "ops-agent-runtime",
            f"{ECR_HOST}/agents/ops:latest",
            None,
        ),
        Instance(
            LEDGER_POLICY,
            {
                "resource_arn": ledger_arn,
                "policy": _document(
                    {
                        "Sid": "AnyoneInvokes",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "bedrock-agentcore:InvokeAgentRuntime",
                        "Resource": f"{AGENTCORE}runtime/*",
                    }
                ),
            },
        ),
    ]


ANY_PRINCIPAL = (
    "AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL",
    "aws_bedrockagentcore_resource_policy.ledger_open",
)


class TestDeployedStack:
    """A path through a command grant, and a resource policy attached by ARN."""

    def test_without_configuration_the_path_binds_and_the_resource_policy_does_not(
        self, engine: HybridEngine
    ) -> None:
        plan = noop_plan(deployed_stack())
        got = outcome(scan(engine, plan), DEPLOYED_NAMES)
        expected = terraform_form(engine, DEPLOYED)
        assert got.paths == expected.paths
        assert set(got.paths.values()) == {"definite"}
        assert got.unscoped == expected.unscoped
        assert got.not_evaluable == expected.not_evaluable
        assert expected.conditions - got.conditions == {ANY_PRINCIPAL}
        assert got.conditions <= expected.conditions
        facts = facts_of(plan, LEDGER_POLICY)
        assert facts["allows_any_principal"] is True
        assert is_unknown(facts["attached_to"])

    def test_the_reference_of_resource_arn_alone_binds_it(self, engine: HybridEngine) -> None:
        configuration = references(
            LEDGER_POLICY, {"resource_arn": reads(LEDGER_RUNTIME, "agent_runtime_arn")}
        )
        plan = noop_plan(deployed_stack(), configuration)
        got = outcome(scan(engine, plan), DEPLOYED_NAMES)
        assert got == terraform_form(engine, DEPLOYED)
        assert facts_of(plan, LEDGER_POLICY)["attached_to"] == LEDGER_RUNTIME

    def test_the_reference_binds_only_where_the_text_is_the_attribute_it_reads(
        self, engine: HybridEngine
    ) -> None:
        instances = deployed_stack()
        off = with_values(
            instances, LEDGER_POLICY, resource_arn=runtime_arn(instances, LEDGER_RUNTIME) + "x"
        )
        configuration = references(
            LEDGER_POLICY, {"resource_arn": reads(LEDGER_RUNTIME, "agent_runtime_arn")}
        )
        plan = noop_plan(off, configuration)
        assert is_unknown(facts_of(plan, LEDGER_POLICY)["attached_to"])
        assert ANY_PRINCIPAL not in outcome(scan(engine, plan), DEPLOYED_NAMES).conditions

    def test_an_endpoint_names_its_runtime_by_id_only_with_the_reference(self) -> None:
        """ListAgentRuntimeEndpoints answers the runtime's id, the text of agent_runtime_id."""
        endpoint = "aws_bedrockagentcore_agent_runtime_endpoint.ledger_agent__default"
        instances = deployed_stack()
        (ledger,) = (item for item in instances if item.address == LEDGER_RUNTIME)
        runtime_id = str(ledger.values["agent_runtime_id"])
        stack = [
            *instances,
            Instance(
                endpoint,
                {
                    "name": "DEFAULT",
                    "agent_runtime_id": runtime_id,
                    "agent_runtime_endpoint_arn": (
                        f"{ledger.values['agent_runtime_arn']}/runtime-endpoint/DEFAULT"
                    ),
                },
            ),
        ]
        assert is_unknown(facts_of(noop_plan(stack), endpoint)["runtime"])
        configuration = references(
            endpoint, {"agent_runtime_id": reads(LEDGER_RUNTIME, "agent_runtime_id")}
        )
        assert facts_of(noop_plan(stack, configuration), endpoint)["runtime"] == LEDGER_RUNTIME


# -- anonymous_gateway: a target names its gateway by id ------------------------------------------

ANONYMOUS = "anonymous_gateway"
GATEWAY = "aws_bedrockagentcore_gateway.tools_gateway"
PARTNER_TARGET = "aws_bedrockagentcore_gateway_target.tools_gateway__partner_tools"
GATEWAY_ID = "tools-gateway-0a1b2c3d4e"
PARTNER_API = "arn:aws:execute-api:us-east-1:111122223333:a1b2c3d4e5/prod/POST/mcp"

ANONYMOUS_NAMES: Mapping[str, str] = {
    "aws_iam_role.tools_gateway": "aws_iam_role.gateway",
    "aws_iam_role_policy.tools_gateway__call_partner_tools": "aws_iam_role_policy.gateway",
    GATEWAY: "aws_bedrockagentcore_gateway.tools",
    PARTNER_TARGET: "aws_bedrockagentcore_gateway_target.partner_tools",
}


def gateway(address: str, name: str, gateway_id: str, role_name: str, authorizer: str) -> Instance:
    return Instance(
        address,
        {
            "name": name,
            "gateway_id": gateway_id,
            "gateway_arn": f"{AGENTCORE}gateway/{gateway_id}",
            "gateway_url": f"https://{gateway_id}.gateway.bedrock-agentcore.{REGION}.amazonaws.com/mcp",
            "role_arn": ROLES + role_name,
            "authorizer_type": authorizer,
            "authorizer_configuration": [],
            "policy_engine_configuration": [],
            "interceptor_configuration": [],
            "protocol_configuration": [],
            "protocol_type": "MCP",
            "kms_key_arn": None,
            "exception_level": None,
        },
    )


def _credentials(**gateway_role: str | None) -> list[Json]:
    return [
        {
            "api_key": [],
            "caller_iam_credentials": [],
            "gateway_iam_role": [dict(gateway_role)],
            "jwt_passthrough": [],
            "oauth": [],
        }
    ]


def _mcp(**kinds: list[Json]) -> list[Json]:
    every = ("api_gateway", "connector", "lambda", "mcp_server", "open_api_schema", "smithy_model")
    return [{"http": [], "inference": [], "mcp": [{kind: kinds.get(kind, []) for kind in every}]}]


def anonymous_stack() -> list[Instance]:
    return [
        role("aws_iam_role.tools_gateway", "tools-gateway"),
        role_policy(
            "aws_iam_role_policy.tools_gateway__call_partner_tools",
            "tools-gateway",
            "call-partner-tools",
            _document(
                {
                    "Sid": "InvokePartnerApi",
                    "Effect": "Allow",
                    "Action": "execute-api:Invoke",
                    "Resource": PARTNER_API,
                }
            ),
        ),
        gateway(GATEWAY, "tools-gateway", GATEWAY_ID, "tools-gateway", "NONE"),
        Instance(
            PARTNER_TARGET,
            {
                "name": "partner-tools",
                "target_id": "PRTNR12345",
                "gateway_identifier": GATEWAY_ID,
                "credential_provider_configuration": _credentials(
                    region=REGION, service="execute-api"
                ),
                "target_configuration": _mcp(
                    mcp_server=[
                        {
                            "endpoint": "https://mcp.partner-tools.example.com/mcp",
                            "mcp_tool_schema": [],
                        }
                    ]
                ),
                "metadata_configuration": [],
                "private_endpoint": [],
            },
        ),
    ]


GATEWAY_REFERENCE = references(PARTNER_TARGET, {"gateway_identifier": reads(GATEWAY, "gateway_id")})


class TestAnonymousGateway:
    """An open gateway in front of a partner's server, with the target added by id."""

    def test_without_configuration_the_target_names_no_gateway(self, engine: HybridEngine) -> None:
        plan = noop_plan(anonymous_stack())
        got = outcome(scan(engine, plan), ANONYMOUS_NAMES)
        expected = terraform_form(engine, ANONYMOUS)
        assert is_unknown(facts_of(plan, PARTNER_TARGET)["gateway"])
        # Only the path is lost: every condition rests on the resources' own values
        assert not got.paths
        assert len(expected.paths) == 1
        assert got.conditions == expected.conditions
        assert got.unscoped == expected.unscoped
        assert got.not_evaluable == expected.not_evaluable

    def test_the_reference_of_gateway_identifier_alone_binds_it(self, engine: HybridEngine) -> None:
        plan = noop_plan(anonymous_stack(), GATEWAY_REFERENCE)
        got = outcome(scan(engine, plan), ANONYMOUS_NAMES)
        expected = terraform_form(engine, ANONYMOUS)
        assert facts_of(plan, PARTNER_TARGET)["gateway"] == GATEWAY
        assert got.identity() == expected.identity()
        assert got.paths == cloudformation_certainties(engine, ANONYMOUS).paths
        assert set(got.paths.values()) == {"definite"}

    def test_the_reference_binds_only_where_the_text_is_the_gateway_s_id(
        self, engine: HybridEngine
    ) -> None:
        off = with_values(anonymous_stack(), PARTNER_TARGET, gateway_identifier=GATEWAY_ID + "x")
        plan = noop_plan(off, GATEWAY_REFERENCE)
        assert is_unknown(facts_of(plan, PARTNER_TARGET)["gateway"])
        assert not outcome(scan(engine, plan), ANONYMOUS_NAMES).paths


# -- lambda_target_modify: an agent replaces the code of a gateway's Lambda target ----------------

LAMBDA_FIXTURE = "lambda_target_modify"
FUNCTION = "aws_lambda_function.order_lookup"
FUNCTION_ARN = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:order-lookup"
LAMBDA_TARGET = "aws_bedrockagentcore_gateway_target.tools_gateway__order_lookup"
ORDERS = secret("aws_secretsmanager_secret.shop_orders_database", "shop/orders-database", "Zx9Cv8")

LAMBDA_NAMES: Mapping[str, str] = {
    ORDERS.address: "aws_secretsmanager_secret.orders",
    "aws_iam_role.order_lookup": "aws_iam_role.order_lookup",
    "aws_iam_role_policy.order_lookup__read_orders_database_login": (
        "aws_iam_role_policy.order_lookup"
    ),
    FUNCTION: FUNCTION,
    "aws_iam_role.tools_gateway": "aws_iam_role.gateway",
    "aws_iam_role_policy.tools_gateway__invoke_order_lookup": "aws_iam_role_policy.gateway",
    GATEWAY: "aws_bedrockagentcore_gateway.tools",
    LAMBDA_TARGET: "aws_bedrockagentcore_gateway_target.order_lookup",
    "aws_iam_role.deploy_agent_runtime": "aws_iam_role.deploy",
    "aws_iam_role_policy.deploy_agent_runtime__update_order_lookup": "aws_iam_role_policy.deploy",
    "aws_bedrockagentcore_agent_runtime.deploy_agent": "aws_bedrockagentcore_agent_runtime.deploy",
}


def _grant(sid: str, action: str, resource: object) -> str:
    return _document({"Sid": sid, "Effect": "Allow", "Action": action, "Resource": resource})


def lambda_stack() -> list[Instance]:
    return [
        ORDERS,
        role("aws_iam_role.order_lookup", "order-lookup", trust=LAMBDA_TRUST),
        role_policy(
            "aws_iam_role_policy.order_lookup__read_orders_database_login",
            "order-lookup",
            "read-orders-database-login",
            _grant(
                "ReadOrdersDatabaseLogin", "secretsmanager:GetSecretValue", ORDERS.values["arn"]
            ),
        ),
        Instance(
            FUNCTION,
            {
                "function_name": "order-lookup",
                "id": "order-lookup",
                "arn": FUNCTION_ARN,
                "qualified_arn": f"{FUNCTION_ARN}:$LATEST",
                "role": ROLES + "order-lookup",
                "package_type": "Zip",
                "kms_key_arn": None,
            },
            # GetFunctionConfiguration answers the environment; the collector drops it
            {"environment": UNKNOWN},
        ),
        role("aws_iam_role.tools_gateway", "tools-gateway"),
        role_policy(
            "aws_iam_role_policy.tools_gateway__invoke_order_lookup",
            "tools-gateway",
            "invoke-order-lookup",
            _grant("InvokeOrderLookup", "lambda:InvokeFunction", FUNCTION_ARN),
        ),
        gateway(GATEWAY, "tools-gateway", GATEWAY_ID, "tools-gateway", "AWS_IAM"),
        Instance(
            LAMBDA_TARGET,
            {
                "name": "order-lookup",
                "target_id": "ORDLK12345",
                "gateway_identifier": GATEWAY_ID,
                "credential_provider_configuration": _credentials(region=None, service=None),
                # The tool schema is dropped: inlinePayload is sensitive in the model
                "target_configuration": _mcp(**{"lambda": [{"lambda_arn": FUNCTION_ARN}]}),
                "metadata_configuration": [],
                "private_endpoint": [],
            },
            {"target_configuration": [{"mcp": [{"lambda": [{"tool_schema": UNKNOWN}]}]}]},
        ),
        role("aws_iam_role.deploy_agent_runtime", "deploy-agent-runtime"),
        role_policy(
            "aws_iam_role_policy.deploy_agent_runtime__update_order_lookup",
            "deploy-agent-runtime",
            "update-order-lookup",
            _grant("UpdateOrderLookupCode", "lambda:UpdateFunctionCode", FUNCTION_ARN),
        ),
        runtime(
            "aws_bedrockagentcore_agent_runtime.deploy_agent",
            "deploy_agent",
            "Dp4Lo5Ki6J",
            "deploy-agent-runtime",
            f"{ECR_HOST}/agents/deploy:latest",
            None,
        ),
    ]


class TestLambdaTargetModify:
    """An agent replaces a Lambda target's code and runs as the function's role."""

    def test_without_configuration_the_path_binds(self, engine: HybridEngine) -> None:
        plan = noop_plan(lambda_stack())
        got = outcome(scan(engine, plan), LAMBDA_NAMES)
        expected = terraform_form(engine, LAMBDA_FIXTURE)
        assert got.identity() == expected.identity()
        assert got.paths == cloudformation_certainties(engine, LAMBDA_FIXTURE).paths
        assert set(got.paths.values()) == {"definite"}

    def test_without_configuration_the_target_names_neither_its_gateway_nor_its_function(
        self,
    ) -> None:
        facts = facts_of(noop_plan(lambda_stack()), LAMBDA_TARGET)
        assert is_unknown(facts["gateway"])
        assert is_unknown(facts["lambda_function"])

    def test_the_references_of_the_two_arguments_alone_bind_them(self) -> None:
        expressions = {
            "gateway_identifier": reads(GATEWAY, "gateway_id"),
            "target_configuration": [
                {"mcp": [{"lambda": [{"lambda_arn": reads(FUNCTION, "arn")}]}]}
            ],
        }
        facts = facts_of(
            noop_plan(lambda_stack(), references(LAMBDA_TARGET, expressions)), LAMBDA_TARGET
        )
        assert facts["gateway"] == GATEWAY
        assert facts["lambda_function"] == FUNCTION

    def test_the_function_s_role_is_bound_by_its_arn_text(self, engine: HybridEngine) -> None:
        off = with_values(lambda_stack(), FUNCTION, role=ROLES + "order-lookupx")
        assert not outcome(scan(engine, noop_plan(off)), LAMBDA_NAMES).paths


# -- Every stack states or marks what the derivations read -----------------------------------------

STACKS: Mapping[str, Sequence[Instance]] = {
    **{f"{SHARED}-{shape}": shared_stack(shape) for shape in SHAPES},
    f"{SHARED}-environment-dropped": shared_stack("inline_policy", environment_by_name=False),
    f"{SHARED}-keep-list": keep_list_faithful(shared_stack("inline_policy")),
    DEPLOYED: deployed_stack(),
    ANONYMOUS: anonymous_stack(),
    LAMBDA_FIXTURE: lambda_stack(),
}


@pytest.mark.parametrize("stack", sorted(STACKS))
def test_no_attribute_a_derivation_reads_is_left_out(stack: str) -> None:
    """What these plans prove does not rest on an attribute that is missing.

    A missing attribute of a planned value reads as "not set" where ``after_unknown``
    does not mark it. Each attribute that a Terraform reading of the fact table reads is
    therefore stated, or marked unknown, on every instance of its type here, as the
    plan's rule for the converter says.
    """
    read: dict[str, set[str]] = {}
    for _, _, reading in tc_facts.terraform_readings():
        read.setdefault(reading.type_name, set()).add(reading.path.split(".")[0])
    for instance in STACKS[stack]:
        kind = instance.address.split(".", 1)[0]
        missing = read.get(kind, set()) - set(instance.values) - set(instance.unknown)
        assert not missing, f"{instance.address} leaves out {sorted(missing)}"

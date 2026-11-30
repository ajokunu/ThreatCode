"""Plans over deployed infrastructure: text names a node wherever a reference would.

A plan that creates its resources knows none of their ARNs and ids: what names another
resource is a read, and the analysis follows the read. A plan over infrastructure that
is deployed already, the usual plan in CI, knows the ARN and the id of everything that
exists. There a property that reads a deployed resource holds the text of its ARN or
id, and a policy that names it holds the text of its ARN. The rule these tests hold the
analysis to: a known value that equals what the plan states for a node names that node,
exactly as a reference does. So a scan of such a plan reports what a scan of the
template of the same stack reports, and as surely.

Three things are held here, each through the real parser, the graph with its role pass
and the engine with the real capability catalog:

- ``tests/fixtures/agentcore/deployed_gateway``: the stack of ``anonymous_gateway``
  with the gateway deployed, in the change that adds its target. Its plan is derived
  from the plan Terraform made of that fixture and from the values the deployed
  resources hold, as the plan of ``deployed_stack`` is, and is held to that derivation.
- ``deployed_stack``, with its policies rewritten: what the plan and the template of
  one stack list for each agent is the same, row by row.
- Small plans written here for single decisions: a policy under its engine, and the
  gateway a target names.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_normalize_deployed import derive_deployed_plan
from threatcode.agentcore import access_adapters
from threatcode.agentcore.normalize import TC_KEY
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import ThreatReport
from threatcode.models.threat import (
    PATH_RULE_PREFIX,
    UNSCOPED_GRANT_RULE_PREFIX,
    ReachCertainty,
    Threat,
)
from threatcode.parsers import detect_and_parse
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

FIXTURES = support.FIXTURES
UPDATE = os.environ.get("THREATCODE_UPDATE_GOLDEN") == "1"
ACCOUNT = "123456789012"
AGENTCORE = f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:"

Resource = dict[str, Any]
# A row of a blast radius: agent, capability, target, certainty, hops, whether own
Row = tuple[str, str, str, str, int, bool]


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    """One engine for the module: loading the built-in rules is most of a scan's cost."""
    return HybridEngine()


def scan_plan(engine: HybridEngine, plan: dict[str, Any]) -> ThreatReport:
    graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(plan))
    return engine.analyze(graph, input_file="plan.json")


def scan_template(engine: HybridEngine, template: dict[str, Any]) -> ThreatReport:
    graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(template))
    return engine.analyze(graph, input_file="template.json")


def path_threats(report: ThreatReport) -> list[Threat]:
    return [threat for threat in report.threats if threat.agent_path is not None]


def rows(report: ThreatReport, names: dict[str, str] | None = None) -> set[Row]:
    """Every row of every blast radius, with each address as ``names`` gives it."""
    known = names or {}
    return {
        (
            known.get(entry.agent, entry.agent),
            row.capability,
            known.get(row.target, row.target),
            row.certainty.value,
            row.hops,
            row.own,
        )
        for entry in report.agent_blast_radius
        for row in entry.reach
    }


def findings(report: ThreatReport, names: dict[str, str] | None = None) -> set[tuple[str, ...]]:
    """The findings of the access analysis: rule, resource, target and certainty."""
    known = names or {}
    found: set[tuple[str, ...]] = set()
    for threat in report.threats:
        resource = known.get(threat.resource_address, threat.resource_address)
        if threat.agent_path is not None:
            target = known.get(threat.agent_path.target, threat.agent_path.target)
            found.add((threat.rule_id, resource, target, threat.agent_path.certainty.value))
        elif threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX):
            found.add((threat.rule_id, resource, "", str(threat.metadata["certainty"])))
    return found


# -- The fixture: an anonymous gateway that is deployed already --------------------------------
#
# The guarded plan script plans without a state, so the plan it made of anonymous_gateway
# creates everything, and the target's gateway_identifier is known only after apply. The
# plan over the deployed gateway is derived from that plan and from deployed.json the one
# way Terraform derives it; ``derive_deployed_plan`` is the derivation of deployed_stack.

SOURCE = "anonymous_gateway"
GATEWAY_DIR = FIXTURES / "deployed_gateway"
PLAN = GATEWAY_DIR / "plan.deployed.json"
DERIVED_BY = "tests/test_agentcore/test_access_deployed.py"
GATEWAY = "aws_bedrockagentcore_gateway.tools"
TARGET = "aws_bedrockagentcore_gateway_target.partner_tools"


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _dumped(document: Any) -> str:
    """As the plan script writes JSON: indented by two, not escaped to ASCII."""
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def _derived() -> dict[str, Any]:
    return derive_deployed_plan(
        _json(FIXTURES / SOURCE / "plan.json"), _json(GATEWAY_DIR / "deployed.json")
    )


def _provenance(plan: dict[str, Any]) -> dict[str, Any]:
    made = _json(FIXTURES / SOURCE / "plan.provenance.json")
    return {
        "generated_by": DERIVED_BY,
        "date": made["date"],
        "terraform_version": plan["terraform_version"],
        "provider": made["provider"],
        "source": made["source"],
        "derived_from": [
            f"tests/fixtures/agentcore/{SOURCE}/plan.json",
            "tests/fixtures/agentcore/deployed_gateway/deployed.json",
        ],
        "commands": made["commands"],
        "varies_between_runs": made["varies_between_runs"],
        "note": (
            "Not printed by Terraform. scripts/regen_terraform_fixtures.sh plans offline "
            "from the .tf sources alone, without a state, so every plan it makes creates "
            f"every resource; it made the plan of {SOURCE}, with the commands above. This "
            "plan over the deployed gateway is derived from that plan and from "
            "deployed.json, the values the deployed resources hold, written by hand and "
            "made up: the gateway, its role and the role's policy are no-op with those "
            "values in prior_state, and the target the change creates knows the id of the "
            f"gateway. {DERIVED_BY} holds this file to that derivation and writes it with "
            "THREATCODE_UPDATE_GOLDEN=1. Nothing was deployed and no AWS API was called."
        ),
    }


def _gateway_report() -> ThreatReport:
    return support.report("deployed_gateway", PLAN.name)


def _recorded(threat: Threat) -> dict[str, Any]:
    """A path finding as an ``expected.json`` holds it."""
    path = threat.agent_path
    assert path is not None
    return {
        "rule_id": threat.rule_id,
        "entry": path.entry,
        "target": path.target,
        "hops": [
            [hop.source, hop.destination, hop.kind.value, hop.capability] for hop in path.hops
        ],
        "certainty": path.certainty.value,
    }


class TestTheDeployedGateway:
    def test_the_plan_is_derived_from_terraform_s_plan_of_the_anonymous_gateway(self) -> None:
        plan = _derived()
        files = {
            PLAN.name: _dumped(plan),
            "plan.deployed.provenance.json": _dumped(_provenance(plan)),
        }
        for name, text in files.items():
            if UPDATE:
                (GATEWAY_DIR / name).write_text(text, encoding="utf-8")
            assert (GATEWAY_DIR / name).read_text(encoding="utf-8") == text, name

    def test_it_is_a_plan_over_a_deployed_gateway_that_adds_the_target(self) -> None:
        plan = _json(PLAN)
        changes = {change["address"]: change["change"] for change in plan["resource_changes"]}

        assert {address: change["actions"] for address, change in changes.items()} == {
            GATEWAY: ["no-op"],
            TARGET: ["create"],
            "aws_iam_role.gateway": ["no-op"],
            "aws_iam_role_policy.gateway": ["no-op"],
        }
        # The target reads the id of the gateway, and the plan knows that id: the
        # property holds its text. What the target itself computes is still unknown.
        identifier = changes[TARGET]["after"]["gateway_identifier"]
        assert identifier == changes[GATEWAY]["after"]["gateway_id"] == "tools-gateway-0a1b2c3d4e"
        assert "gateway_identifier" not in changes[TARGET]["after_unknown"]
        assert changes[TARGET]["after_unknown"]["target_id"] is True
        # In the plan Terraform made, the same property is known only after apply
        created = _json(FIXTURES / SOURCE / "plan.json")
        target = next(c for c in created["resource_changes"] if c["address"] == TARGET)
        assert target["change"]["after_unknown"]["gateway_identifier"] is True

    def test_the_target_names_its_gateway_by_text_and_the_fact_says_which(self) -> None:
        graph = support.graph("deployed_gateway", PLAN.name)

        assert only_scope(graph).nodes[TARGET].properties[TC_KEY]["gateway"] == GATEWAY
        assert only_scope(graph).nodes[TARGET].attribute("gateway_identifier").text == (  # type: ignore[union-attr]
            "tools-gateway-0a1b2c3d4e"
        )

    def test_the_scan_reports_what_the_templates_report(self) -> None:
        """The path of the intent, with the certainty the intent gives a template."""
        names = support.names_by_address(SOURCE, "terraform")
        wanted = set()
        for path in support.intent(SOURCE)["paths"]:
            hops = tuple(
                (hop["from"], hop["to"], hop["kind"], hop["capability"]) for hop in path["hops"]
            )
            certainty = path["certainty"]["cloudformation"]["value"]
            wanted.add((path["entry"], path["target"], path["capability"], hops, certainty))

        found = set()
        for threat in path_threats(_gateway_report()):
            path = threat.agent_path
            assert path is not None
            hops = tuple(
                (names[hop.source], names[hop.destination], hop.kind.value, hop.capability)
                for hop in path.hops
            )
            found.add(
                (names[path.entry], names[path.target], path.capability, hops, path.certainty.value)
            )

        assert found == wanted
        assert len(found) == 1

    def test_the_path_rests_on_the_open_gateway_and_on_nothing_else(self) -> None:
        (threat,) = path_threats(_gateway_report())
        assert threat.agent_path is not None
        (hop,) = threat.agent_path.hops

        assert threat.rule_id == f"{PATH_RULE_PREFIX}GATEWAY_INVOKE"
        assert hop.certainty is ReachCertainty.DEFINITE
        assert hop.open_access is not None and hop.open_access.resource == GATEWAY
        assert hop.evidence == () and hop.assumptions == ()
        # A definite path has the severity of its capability and full confidence
        assert (threat.severity.value, threat.confidence) == ("medium", 1.0)

    def test_everything_else_is_what_the_plan_that_creates_the_gateway_reports(self) -> None:
        """Every other finding, the role findings and what was not evaluated: unchanged."""
        created = support.report(SOURCE, "plan.json")
        deployed = _gateway_report()

        def others(report: ThreatReport) -> list[tuple[str, str]]:
            return sorted(
                (threat.rule_id, threat.resource_address)
                for threat in report.threats
                if threat.agent_path is None
            )

        assert others(deployed) == others(created)
        assert deployed.not_evaluable == created.not_evaluable == []
        assert [entry.agent for entry in deployed.agent_blast_radius] == [GATEWAY]

    def test_the_paths_are_the_recorded_ones(self) -> None:
        actual = {
            "fixture": "deployed_gateway",
            "recorded_by": DERIVED_BY,
            "paths": {
                "deployed": [_recorded(threat) for threat in path_threats(_gateway_report())]
            },
        }
        path = GATEWAY_DIR / "expected.json"
        if UPDATE:
            path.write_text(json.dumps(actual, indent=2) + "\n", encoding="utf-8")
        assert actual == _json(path)

    def test_the_command_line_counts_one_definite_path(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with pytest.raises(SystemExit) as exit_:
            cli.main(args=["scan", str(PLAN), "--no-llm", "-f", "json"], prog_name="threatcode")
        captured = capsys.readouterr()

        assert exit_.value.code == 1
        assert "1 agent, 1 attack path (1 definite), 0 roles not evaluable" in captured.err
        report = json.loads(captured.out)
        assert [t["rule_id"] for t in report["threats"] if t.get("agent_path")] == [
            f"{PATH_RULE_PREFIX}GATEWAY_INVOKE"
        ]

    def test_the_file_is_read_as_a_plan(self) -> None:
        assert detect_and_parse(PLAN).format_type == "terraform_plan"


class TestTheGatewayATargetNames:
    """``access_adapters.open_gateway_targets`` on the plan, with the property changed."""

    @staticmethod
    def _forwarded(plan: dict[str, Any]) -> tuple[access_adapters.ForwardedTo, ...]:
        graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(plan))
        return access_adapters.open_gateway_targets(only_scope(graph), GATEWAY)

    @staticmethod
    def _with_identifier(text: str) -> dict[str, Any]:
        plan: dict[str, Any] = _json(PLAN)
        for change in plan["resource_changes"]:
            if change["address"] == TARGET:
                change["change"]["after"]["gateway_identifier"] = text
        for resource in plan["planned_values"]["root_module"]["resources"]:
            if resource["address"] == TARGET:
                resource["values"]["gateway_identifier"] = text
        return plan

    def test_the_text_of_the_gateway_s_id_is_the_gateway_and_assumes_nothing(self) -> None:
        assert self._forwarded(_json(PLAN)) == (access_adapters.ForwardedTo(TARGET),)

    def test_a_read_of_the_gateway_is_the_gateway_on_an_assumption(self) -> None:
        """The plan Terraform made: the value is known only after apply."""
        (forwarded,) = self._forwarded(_json(FIXTURES / SOURCE / "plan.json"))

        assert forwarded.address == TARGET
        assert [assumption.kind.value for assumption in forwarded.assumptions] == ["computed_read"]

    def test_other_text_than_the_gateway_states_names_no_gateway(self) -> None:
        """``coalesce(var.gateway, gateway.id)`` reads the gateway and may hold another id."""
        assert self._forwarded(self._with_identifier("other-gateway-9z8y7x6w5v")) == ()

    def test_the_text_decides_and_not_the_fact_alone(self) -> None:
        """A fact that names the gateway beside text the gateway does not state: no target."""
        graph = InfraGraph.from_parsed(
            TerraformPlanParser(resolve=True).parse(
                self._with_identifier("other-gateway-9z8y7x6w5v")
            )
        )
        only_scope(graph).nodes[TARGET].properties[TC_KEY]["gateway"] = GATEWAY

        assert access_adapters.open_gateway_targets(only_scope(graph), GATEWAY) == ()

    def test_a_reference_to_another_gateway_than_the_fact_names_is_no_target(self) -> None:
        """Two readers of one property: where they disagree, nothing is said."""
        template = support.loaded(SOURCE, "template.yml")
        gateway = template["Resources"]["ToolsGateway"]
        template["Resources"]["SecondGateway"] = copy.deepcopy(gateway)
        graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(template))
        target = only_scope(graph).nodes["PartnerToolsTarget"]
        assert target.properties[TC_KEY]["gateway"] == "ToolsGateway"
        assert access_adapters.open_gateway_targets(only_scope(graph), "ToolsGateway") == (
            access_adapters.ForwardedTo("PartnerToolsTarget"),
        )

        target.properties[TC_KEY]["gateway"] = "SecondGateway"

        assert access_adapters.open_gateway_targets(only_scope(graph), "SecondGateway") == ()
        assert access_adapters.open_gateway_targets(only_scope(graph), "ToolsGateway") == ()
        assert access_adapters.open_gateway_targets(only_scope(graph), "NoSuchGateway") == ()

    def test_what_a_node_states_for_its_identity(self) -> None:
        graph = support.graph("deployed_gateway", PLAN.name)

        # The ARN and the id AWS made. The name somebody chose for a gateway is no
        # identifier of it: the identity table lists none
        assert access_adapters.stated_identity(only_scope(graph).nodes[GATEWAY]) == {
            f"{AGENTCORE}gateway/tools-gateway-0a1b2c3d4e",
            "tools-gateway-0a1b2c3d4e",
        }
        # A gateway the change creates states nothing AWS computes
        created = support.graph(SOURCE, "plan.json")
        assert access_adapters.stated_identity(only_scope(created).nodes[GATEWAY]) == frozenset()
        # A role is named by the name the input gives it, deployed or not
        assert access_adapters.stated_identity(
            only_scope(created).nodes["aws_iam_role.gateway"]
        ) == {"tools-gateway"}


# -- One stack, as a template and as a plan over it: the same rows ------------------------------

STACK = "deployed_stack"
LEDGER_ARN = f"{AGENTCORE}runtime/ledger_agent-Xq7Rz2Lm9P"
COMMAND = "bedrock-agentcore:InvokeAgentRuntimeCommand"


def _plan_with_policy(statements: list[dict[str, Any]]) -> dict[str, Any]:
    """The plan of ``deployed_stack`` with other statements in the operations agent's policy."""
    plan = support.loaded(STACK, "plan.json")
    document = json.dumps({"Version": "2012-10-17", "Statement": statements})
    address = "aws_iam_role_policy.ops"
    for change in plan["resource_changes"]:
        if change["address"] == address:
            change["change"]["after"]["policy"] = document
    for resource in plan["planned_values"]["root_module"]["resources"]:
        if resource["address"] == address:
            resource["values"]["policy"] = document
    return plan


def _template_with_policy(statements: list[dict[str, Any]]) -> dict[str, Any]:
    template = support.loaded(STACK, "template.yml")
    document = template["Resources"]["OpsRolePolicy"]["Properties"]["PolicyDocument"]
    document["Statement"] = statements
    return template


def _ledger(suffix: str = "") -> dict[str, Any]:
    """The ARN of the ledger agent as a template refers to it, with what follows it."""
    arn = {"Fn::GetAtt": ["LedgerRuntime", "AgentRuntimeArn"]}
    return arn if not suffix else {"Fn::Join": ["", [arn, suffix]]}


def _statement(effect: str, resources: list[Any]) -> dict[str, Any]:
    return {"Effect": effect, "Action": COMMAND, "Resource": resources}


class TestOneStackAsATemplateAndAsAPlanOverIt:
    def _both(
        self,
        engine: HybridEngine,
        by_text: list[dict[str, Any]] | None = None,
        by_reference: list[dict[str, Any]] | None = None,
    ) -> tuple[ThreatReport, ThreatReport, dict[str, str], dict[str, str]]:
        plan = support.loaded(STACK, "plan.json") if by_text is None else _plan_with_policy(by_text)
        template = (
            support.loaded(STACK, "template.yml")
            if by_reference is None
            else _template_with_policy(by_reference)
        )
        return (
            scan_plan(engine, plan),
            scan_template(engine, template),
            support.names_by_address(STACK, "terraform"),
            support.names_by_address(STACK, "yaml"),
        )

    def test_the_fixture_lists_the_same_rows_in_both(self, engine: HybridEngine) -> None:
        planned, written, in_plan, in_template = self._both(engine)

        assert rows(planned, in_plan) == rows(written, in_template)
        assert findings(planned, in_plan) == findings(written, in_template)
        # The grant names the ledger agent by the text of its ARN. It says nothing of
        # the operations agent, which this change creates and whose ARN is not known:
        # no row of unknown certainty for the agent's own runtime
        assert rows(planned, in_plan) == {
            ("ledger_runtime", "secrets.read", "ledger_secret", "definite", 1, True),
            ("ops_runtime", "runtime.exec", "ledger_runtime", "definite", 1, False),
            ("ops_runtime", "secrets.read", "ledger_secret", "definite", 2, False),
        }

    def test_a_deny_on_the_text_of_one_arn_is_no_doubt_about_another_agent(
        self, engine: HybridEngine
    ) -> None:
        """Allowed everywhere, denied on the ledger agent: the agent's own runtime is certain.

        The operations agent is created by the change, so its ARN is not known. A Deny
        on the text of the ledger agent's ARN is anchored to the ledger agent, as a
        Deny on a reference to it is, and is left out of what is asked about any other
        runtime: two nodes are two resources.
        """
        planned, written, in_plan, in_template = self._both(
            engine,
            by_text=[
                _statement("Allow", ["*"]),
                _statement("Deny", [LEDGER_ARN, f"{LEDGER_ARN}/runtime-endpoint/*"]),
            ],
            by_reference=[
                _statement("Allow", ["*"]),
                _statement("Deny", [_ledger(), _ledger("/runtime-endpoint/*")]),
            ],
        )

        assert rows(planned, in_plan) == rows(written, in_template)
        assert findings(planned, in_plan) == findings(written, in_template)
        assert rows(planned, in_plan) == {
            ("ledger_runtime", "secrets.read", "ledger_secret", "definite", 1, True),
            ("ops_runtime", "runtime.exec", "ops_runtime", "definite", 1, True),
        }

    def test_the_text_of_an_arn_and_a_wildcard_is_anchored_to_a_runtime(
        self, engine: HybridEngine
    ) -> None:
        """No id of a runtime begins another, so the ARN and ``*`` is that runtime alone."""
        planned, written, in_plan, in_template = self._both(
            engine,
            by_text=[_statement("Allow", ["*"]), _statement("Deny", [f"{LEDGER_ARN}*"])],
            by_reference=[_statement("Allow", ["*"]), _statement("Deny", [_ledger("*")])],
        )

        assert rows(planned, in_plan) == rows(written, in_template)
        assert ("ops_runtime", "runtime.exec", "ops_runtime", "definite", 1, True) in rows(
            planned, in_plan
        )

    def test_text_that_only_starts_as_the_arn_does_is_another_resource(
        self, engine: HybridEngine
    ) -> None:
        """``...Xq7Rz2Lm9Pzz`` is no ARN of the ledger agent and nothing under it."""
        other = f"{LEDGER_ARN}zz"
        grant = _statement("Allow", [other, f"{other}/runtime-endpoint/*"])
        planned = scan_plan(engine, _plan_with_policy([grant]))
        names = support.names_by_address(STACK, "terraform")

        assert not [row for row in rows(planned, names) if row[2] == "ledger_runtime"]
        # It names something the input does not create: one external target, conditional
        external = [row for row in rows(planned, names) if row[2].startswith("external:")]
        assert [(row[1], row[3]) for row in external] == [("runtime.exec", "conditional")]

    def test_the_analysis_asks_no_more_of_the_plan_than_of_the_template(
        self, engine: HybridEngine
    ) -> None:
        """Text that names a node is asked about that node only, as a reference is."""
        from threatcode.agentcore import access

        counts = []
        for form in ("plan.json", "template.yml"):
            graph = support.graph(STACK, form)
            analysis = access.analyze(
                only_scope(graph), only_scope(graph).roles, access_adapters.default_catalog()
            )
            counts.append(analysis.operations)

        assert counts[0] <= counts[1]


# -- Small plans written here -------------------------------------------------------------------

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


def reads(*names: str) -> dict[str, Any]:
    """The expression of an argument that refers to resources, as a plan records it."""
    references: list[str] = []
    for name in names:
        references += [name, name.rsplit(".", 1)[0]]
    return {"references": references}


def deployed(values: dict[str, Any], **expressions: Any) -> Resource:
    """A resource that exists: every attribute is known when the plan is made."""
    return {"values": values, "unknown": {}, "expressions": expressions}


def plan_over(resources: dict[str, Resource]) -> dict[str, Any]:
    """A plan of the resources, by address, as ``terraform show -json`` writes one."""
    planned, changes, configured = [], [], []
    for address, resource in resources.items():
        type_name, name = address.split(".")
        head = {
            "address": address,
            "mode": "managed",
            "type": type_name,
            "name": name,
            "provider_name": "registry.terraform.io/hashicorp/aws",
        }
        values = copy.deepcopy(resource["values"])
        planned.append({**head, "schema_version": 0, "values": values})
        changes.append(
            {
                **head,
                "change": {
                    "actions": ["create"] if resource["unknown"] else ["no-op"],
                    "before": None if resource["unknown"] else values,
                    "after": values,
                    "after_unknown": resource["unknown"],
                },
            }
        )
        configured.append(
            {**head, "provider_config_key": "aws", "expressions": resource["expressions"]}
        )
    return {
        "format_version": "1.2",
        "terraform_version": "1.17.2",
        "planned_values": {"root_module": {"resources": planned}},
        "resource_changes": changes,
        "configuration": {
            "provider_config": {
                "aws": {"name": "aws", "full_name": "registry.terraform.io/hashicorp/aws"}
            },
            "root_module": {"resources": configured},
        },
    }


def role(name: str) -> Resource:
    return deployed(
        {
            "name": name,
            "path": "/",
            "id": name,
            "arn": f"arn:aws:iam::{ACCOUNT}:role/{name}",
            "assume_role_policy": TRUST,
            "inline_policy": [],
            "managed_policy_arns": [],
            "permissions_boundary": None,
        }
    )


def role_policy(role_name: str, *statements: dict[str, Any]) -> Resource:
    document = json.dumps({"Version": "2012-10-17", "Statement": list(statements)})
    return deployed(
        {"name": "access", "role": role_name, "policy": document},
        role=reads("aws_iam_role.agent.id"),
    )


def runtime(role_name: str) -> Resource:
    return deployed(
        {
            "agent_runtime_name": "agent",
            "agent_runtime_arn": f"{AGENTCORE}runtime/agent-0123456789",
            "agent_runtime_id": "agent-0123456789",
            "authorizer_configuration": [],
            "network_configuration": [{"network_mode": "PUBLIC", "network_mode_config": []}],
            "role_arn": f"arn:aws:iam::{ACCOUNT}:role/{role_name}",
        },
        role_arn=reads("aws_iam_role.agent.arn"),
    )


ENGINE_ARN = f"{AGENTCORE}policy-engine/guard-0123456789"
UPDATE_POLICY = "bedrock-agentcore:UpdatePolicy"


def engine_and_policy() -> dict[str, Resource]:
    """A policy engine and one policy in it, both deployed."""
    return {
        "aws_bedrockagentcore_policy_engine.guard": deployed(
            {
                "name": "guard",
                "policy_engine_arn": ENGINE_ARN,
                "policy_engine_id": "guard-0123456789",
            }
        ),
        "aws_bedrockagentcore_policy.rule": deployed(
            {
                "name": "rule",
                "policy_engine_id": "guard-0123456789",
                "policy_arn": f"{ENGINE_ARN}/policy/rule-0123456789",
                "policy_id": "rule-0123456789",
            },
            policy_engine_id=reads("aws_bedrockagentcore_policy_engine.guard.policy_engine_id"),
        ),
    }


def stack(*statements: dict[str, Any]) -> dict[str, Any]:
    """An agent whose role holds ``statements``, beside a policy engine and its policy."""
    return plan_over(
        {
            "aws_iam_role.agent": role("agent"),
            "aws_iam_role_policy.agent": role_policy("agent", *statements),
            "aws_bedrockagentcore_agent_runtime.agent": runtime("agent"),
            **engine_and_policy(),
        }
    )


AGENT = "aws_bedrockagentcore_agent_runtime.agent"
RULE = "aws_bedrockagentcore_policy.rule"
GUARD = "aws_bedrockagentcore_policy_engine.guard"


class TestAPolicyUnderItsEngine:
    """The ARN of a deployed policy continues the ARN of its engine: both are text.

    Changing a policy is asked on the policy and on its engine. A grant that names the
    engine and ``/policy/*`` under it by the text of the engine's ARN is anchored to
    the engine, as one written with a reference is, and holds for every policy the
    engine holds: the policy lies under the engine by the text of the two ARNs.
    """

    def test_the_plan_states_both_arns_and_the_policy_names_its_engine(self) -> None:
        graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(stack()))

        assert only_scope(graph).nodes[RULE].properties[TC_KEY]["policy_engine"] == GUARD
        arns = access_adapters.RoleArns()
        assert (
            str(arns.arn(only_scope(graph).nodes[RULE])) == f"{ENGINE_ARN}/policy/rule-0123456789"
        )
        assert str(arns.arn(only_scope(graph).nodes[GUARD])) == ENGINE_ARN

    def test_a_grant_on_what_lies_under_the_engine_reaches_its_policy(
        self, engine: HybridEngine
    ) -> None:
        grant = {
            "Effect": "Allow",
            "Action": UPDATE_POLICY,
            "Resource": [ENGINE_ARN, f"{ENGINE_ARN}/policy/*"],
        }
        report = scan_plan(engine, stack(grant))

        assert (AGENT, "control.tamper", RULE, "definite", 1, False) in rows(report)
        # Every policy of the engine, not this policy alone: a finding
        assert (f"{PATH_RULE_PREFIX}CONTROL_TAMPER", AGENT, RULE, "definite") in findings(report)

    def test_a_grant_on_the_policy_alone_is_a_grant_on_that_policy(
        self, engine: HybridEngine
    ) -> None:
        grant = {
            "Effect": "Allow",
            "Action": UPDATE_POLICY,
            "Resource": [ENGINE_ARN, f"{ENGINE_ARN}/policy/rule-0123456789"],
        }
        report = scan_plan(engine, stack(grant))

        assert (AGENT, "control.tamper", RULE, "definite", 1, False) in rows(report)
        # Written for exactly this policy, on a role one agent runs as: inventory
        assert not findings(report)

    def test_a_grant_on_another_engine_s_policies_reaches_nothing_here(
        self, engine: HybridEngine
    ) -> None:
        other = f"{AGENTCORE}policy-engine/other-0123456789"
        grant = {"Effect": "Allow", "Action": UPDATE_POLICY, "Resource": [other, f"{other}/*"]}
        report = scan_plan(engine, stack(grant))

        assert not [row for row in rows(report) if row[2] == RULE]


def created(values: dict[str, Any], *unknown: str, **expressions: Any) -> Resource:
    """A resource the plan creates: the attributes in ``unknown`` are known after apply."""
    return {"values": values, "unknown": dict.fromkeys(unknown, True), "expressions": expressions}


def new_rule(*, engine_known: bool = True) -> Resource:
    """A policy the plan adds to the engine; it has no id and no ARN yet."""
    values = {"name": "rule", "policy_engine_id": "guard-0123456789"} if engine_known else {}
    unknown = (
        ("policy_arn", "policy_id")
        if engine_known
        else ("policy_arn", "policy_id", "policy_engine_id")
    )
    return created(
        {"name": "rule", **values},
        *unknown,
        policy_engine_id=reads("aws_bedrockagentcore_policy_engine.guard.policy_engine_id"),
    )


def stack_that_adds_a_rule(
    *statements: dict[str, Any], engine: Resource | None = None
) -> dict[str, Any]:
    """The stack with its engine deployed and the policy in it still to be created."""
    resources = {
        "aws_iam_role.agent": role("agent"),
        "aws_iam_role_policy.agent": role_policy("agent", *statements),
        "aws_bedrockagentcore_agent_runtime.agent": runtime("agent"),
        **engine_and_policy(),
        RULE: new_rule(engine_known=engine is None),
    }
    if engine is not None:
        resources[GUARD] = engine
    return plan_over(resources)


class TestAPolicyAddedToADeployedEngine:
    """A resource that is created under one that exists has an ARN that begins as the other's.

    The plan states the ARN of the engine, and the policy names the engine by the id
    the plan states. Its own ARN is not known, and it will be the ARN of the engine,
    ``/policy/`` and an id: the same account, region and partition. So a grant written
    with the text of the engine's ARN on what lies under the engine covers the new
    policy for certain, exactly as it covers a policy that exists, and a grant on
    another engine provably does not.
    """

    def test_its_arn_is_the_stated_arn_of_the_engine_and_its_own_id(self) -> None:
        graph = InfraGraph.from_parsed(
            TerraformPlanParser(resolve=True).parse(stack_that_adds_a_rule())
        )

        assert only_scope(graph).nodes[RULE].properties[TC_KEY]["policy_engine"] == GUARD
        written = access_adapters.RoleArns(only_scope(graph).nodes).spelled(
            only_scope(graph).nodes[RULE]
        )
        assert str(written) == f"{ENGINE_ARN}/policy/<node:{RULE}#id>"
        # Without the nodes nothing says what the engine's ARN is: a reference stands for its id
        assert f"<node:{GUARD}#id>" in str(
            access_adapters.RoleArns().spelled(only_scope(graph).nodes[RULE])
        )

    @pytest.mark.parametrize("under", ["/policy/*", "/*", "*"])
    def test_a_grant_on_what_lies_under_the_engine_reaches_it_as_it_reaches_one_that_exists(
        self, engine: HybridEngine, under: str
    ) -> None:
        grant = {
            "Effect": "Allow",
            "Action": UPDATE_POLICY,
            "Resource": [ENGINE_ARN, f"{ENGINE_ARN}{under}"],
        }

        added = scan_plan(engine, stack_that_adds_a_rule(grant))
        existing = scan_plan(engine, stack(grant))

        assert (AGENT, "control.tamper", RULE, "definite", 1, False) in rows(added)
        assert (f"{PATH_RULE_PREFIX}CONTROL_TAMPER", AGENT, RULE, "definite") in findings(added)
        assert rows(added) == rows(existing)
        assert findings(added) == findings(existing)

    def test_a_grant_on_another_engine_s_policies_does_not_reach_it(
        self, engine: HybridEngine
    ) -> None:
        other = f"{AGENTCORE}policy-engine/other-0123456789"
        grant = {"Effect": "Allow", "Action": UPDATE_POLICY, "Resource": [other, f"{other}/*"]}

        report = scan_plan(engine, stack_that_adds_a_rule(grant))

        assert not [row for row in rows(report) if row[2] == RULE]

    def test_under_an_engine_that_is_created_too_nothing_is_certain(
        self, engine: HybridEngine
    ) -> None:
        """The ARN of the engine is not in the plan, so text proves nothing about it."""
        grant = {
            "Effect": "Allow",
            "Action": UPDATE_POLICY,
            "Resource": [ENGINE_ARN, f"{ENGINE_ARN}/policy/*"],
        }
        guard = created({"name": "guard"}, "policy_engine_arn", "policy_engine_id")

        report = scan_plan(engine, stack_that_adds_a_rule(grant, engine=guard))

        assert not [row for row in rows(report) if row[2] == RULE and row[3] == "definite"]
        assert not [found for found in findings(report) if RULE in found and "definite" in found]


# -- A secret that exists, named as AWS documents it ---------------------------------------------

SECRET = "aws_secretsmanager_secret.ledger"
SECRET_STEM = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:finance/ledger-credentials"
UNSCOPED_READ = f"{UNSCOPED_GRANT_RULE_PREFIX}SECRETS_READ"


def _plan_with_secret_grant(resource: str) -> dict[str, Any]:
    """The plan of ``deployed_stack`` with the ledger agent's one grant on ``resource``.

    The role exists, so the plan states its policy twice: on the policy resource and
    in the role's own ``inline_policy``.
    """
    plan = support.loaded(STACK, "plan.json")
    statement = {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": resource}
    document = json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    held = [change["change"]["after"] for change in plan["resource_changes"]]
    held += [item["values"] for item in plan["planned_values"]["root_module"]["resources"]]
    for values in held:
        if values.get("name") == "read-ledger-credentials":
            values["policy"] = document
        for inline in values.get("inline_policy") or []:
            inline["policy"] = document
    return plan


class TestASecretThatExistsNamedByItsName:
    """The ARN of a secret ends in six characters AWS adds to its name.

    ``secret:<name>-??????`` is how AWS documents to name one secret. A template knows
    the name and not the characters; a plan over a secret that exists states the whole
    ARN. In both, a grant on the name and six characters, each written out or as a
    question mark, is a grant on that secret and no wildcard grant of the role. A star
    in their place is one: ``name-*`` also names ``name-archive-AbCdEf``.
    """

    @pytest.mark.parametrize("suffix", ["-Q2v8Lm", "-??????", "-Q2v8L?"])
    def test_a_grant_on_the_name_and_its_suffix_is_a_grant_on_the_secret(
        self, engine: HybridEngine, suffix: str
    ) -> None:
        report = scan_plan(engine, _plan_with_secret_grant(SECRET_STEM + suffix))
        found = findings(report)

        # What the fixture reports with the ARN written out, and no finding about the role
        assert found == {
            (
                f"{PATH_RULE_PREFIX}SECRETS_READ",
                "aws_bedrockagentcore_agent_runtime.ops",
                SECRET,
                "definite",
            )
        }
        ledger = "aws_bedrockagentcore_agent_runtime.ledger"
        assert (ledger, "secrets.read", SECRET, "definite", 1, True) in rows(report)

    @pytest.mark.parametrize(
        "resource", [f"{SECRET_STEM}*", f"{SECRET_STEM[:-4]}*", f"{SECRET_STEM}-*"]
    )
    def test_a_glob_that_can_name_another_secret_is_a_wildcard_grant(
        self, engine: HybridEngine, resource: str
    ) -> None:
        """``...credentials*`` also names ``credentials-archive``: the role finding is raised."""
        report = scan_plan(engine, _plan_with_secret_grant(resource))

        assert (UNSCOPED_READ, "aws_iam_role.ledger", "", "conditional") in findings(report)

    def test_a_grant_on_another_name_does_not_reach_the_secret(self, engine: HybridEngine) -> None:
        report = scan_plan(engine, _plan_with_secret_grant(f"{SECRET_STEM}2-??????"))

        assert not [row for row in rows(report) if row[2] == SECRET]

    def test_how_the_arn_of_a_secret_that_exists_is_written_out(self) -> None:
        graph = support.graph(STACK, "plan.json")
        node = only_scope(graph).nodes[SECRET]
        arns = access_adapters.RoleArns()

        assert str(arns.arn(node)) == f"{SECRET_STEM}-Q2v8Lm"
        assert str(arns.spelled(node)) == (f"{SECRET_STEM}-<node:{SECRET}#attr:generated-suffix>")
        bound = {binding.ref: binding.text for binding in arns.bindings([node])}
        assert bound[f"node:{SECRET}#attr:generated-suffix"] == "Q2v8Lm"
        assert bound[f"node:{SECRET}#arn"] == arns.spelled(node)

    @pytest.mark.parametrize(
        ("name", "arn"),
        [
            # The ARN does not end in the stated name, a hyphen and six characters
            ("finance/other", f"{SECRET_STEM}-Q2v8Lm"),
            ("finance/ledger-credentials", f"{SECRET_STEM}-Q2v8"),
            ("finance/ledger-credentials", f"{SECRET_STEM}-Q2v8L_"),
            ("finance/ledger-credentials", f"{SECRET_STEM}Q2v8Lm"),
        ],
    )
    def test_nothing_is_cut_from_an_arn_of_another_shape(self, name: str, arn: str) -> None:
        plan = plan_over({SECRET: deployed({"name": name, "arn": arn, "id": arn})})
        graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(plan))
        arns = access_adapters.RoleArns()

        assert str(arns.spelled(only_scope(graph).nodes[SECRET])) == arn
        assert not [
            b for b in arns.bindings([only_scope(graph).nodes[SECRET]]) if "suffix" in b.ref
        ]

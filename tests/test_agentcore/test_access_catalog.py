"""The capability catalog as the access analysis takes it, and the ARNs it asks about.

``access_catalog`` turns each entry of ``threatcode.agentcore.capabilities`` into an
``access.Capability``; ``access_adapters.RoleArns`` writes the ARN of a node out from the
ARN format of the vendored service reference. The tests here hold both to the tables
they read, and then run the real catalog on small templates, through the parser, to
show each thing the catalog says beyond "these actions on that target": where an action
is asked, an action without a resource type, an update that names a role, a target no
source settles, the resource policy of a target, and a target that exists only under a
condition.
"""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from tests.test_agentcore.scope_support import only_scope
from threatcode import iam
from threatcode.agentcore import (
    access,
    access_adapters,
    access_catalog,
    access_iam,
    access_reach,
    capabilities,
)
from threatcode.agentcore.access import Gate, Relation
from threatcode.agentcore.access_catalog import CatalogShapeError
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam import roles as iam_roles
from threatcode.iam.policy import PolicyValue, Unresolved
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import ThreatReport
from threatcode.models.threat import AgentPath, AssumptionKind, HopKind, PathAssumption
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

AC = "bedrock-agentcore"
CATALOG = access_catalog.adapted()
BY_ID = {item.id: item for item in CATALOG.capabilities()}

PLACE = "<pseudo:AWS::Partition>:{service}:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>"


def arn(service: str, resource: str) -> str:
    return f"arn:{PLACE.format(service=service)}:{resource}"


# -- The catalog, adapted ------------------------------------------------------------------


class TestEveryEntryOfTheCatalog:
    def test_a_capability_stands_for_itself_and_a_family_for_its_members(self) -> None:
        ids = [item.id for item in CATALOG.capabilities()]

        assert len(capabilities.CAPABILITIES) == 22
        assert len(ids) == 19 == len(set(ids))
        assert set(ids) == {item.family_id for item in capabilities.CAPABILITIES}
        # A family stands where its first member does, in catalog order
        first = [item.family_id for item in capabilities.CAPABILITIES]
        assert ids == list(dict.fromkeys(first))
        family = BY_ID[capabilities.PASS_ROLE_CREATE]
        assert isinstance(family, access_catalog.CatalogCapability)
        assert family.members == (
            "iam.pass_role_create.runtime",
            "iam.pass_role_create.harness",
            "iam.pass_role_create.code_interpreter",
            "iam.pass_role_create.browser",
        )
        assert len(family.ways) == 4
        for item in CATALOG.capabilities():
            assert CATALOG.get(item.id) is item
        assert CATALOG.get("iam.pass_role_create.runtime") is None
        assert CATALOG.get("no.such") is None

    def test_it_is_the_catalog_the_engine_analyzes_with(self) -> None:
        assert access_adapters.default_catalog() is CATALOG

    @pytest.mark.parametrize("item", capabilities.CAPABILITIES, ids=lambda item: item.id)
    def test_what_an_entry_says_is_what_the_analysis_is_handed(
        self, item: capabilities.Capability
    ) -> None:
        adapted = BY_ID[item.family_id]

        assert adapted.hop.value == item.hop.value
        assert adapted.severity is item.severity
        assert [gate.value for gate in adapted.gates] == [
            gate.value
            for gate in item.gates
            if gate
            not in (
                capabilities.Gate.TARGET_ROLE_TRUSTS_AGENTCORE,
                capabilities.Gate.TARGET_ROLE_TRUSTS_CALLER,
            )
        ]
        trusts_service = capabilities.Gate.TARGET_ROLE_TRUSTS_AGENTCORE in item.gates
        assert (adapted.passes_role_to == "bedrock-agentcore.amazonaws.com") is trusts_service
        assert adapted.target_kinds == tuple(
            access_catalog.kind_name(target) for target in item.targets
        )
        on_target = [need for need in item.needs if need.on is capabilities.On.TARGET]
        for target in item.targets:
            groups = adapted.needs(access_catalog.kind_name(target))
            assert [group.actions for group in groups] == [
                capabilities.actions_on(need, target) for need in on_target
            ]
            assert [group.unlisted is not None for group in groups] == [
                need.unlisted is not None for need in on_target
            ]
            assumed = adapted.assumed(access_catalog.kind_name(target))
            assert (assumed is not None) is (target.assumed is not None)

    def test_the_metadata_is_what_a_rule_carries(self) -> None:
        metadata = BY_ID["memory.read"].metadata
        entry = capabilities.capability("memory.read")

        assert metadata["summary"] == entry.summary
        assert metadata["owasp"] == {"agentic_top_10": list(entry.owasp_agentic)}
        assert metadata["mitre"] == {"techniques": list(entry.attack)}
        assert metadata["facts"] == list(entry.facts)
        assert metadata["provenance"] == "docs-derived"
        family = BY_ID[capabilities.PASS_ROLE_CREATE].metadata
        assert family["ways"] == [item.id for item in capabilities.members("iam.pass_role_create")]
        assert family["summary"].startswith("Create a runtime, a harness, a code interpreter")
        assert set(family["facts"]) == {
            fact for item in capabilities.members("iam.pass_role_create") for fact in item.facts
        }

    def test_the_fact_gates_read_the_facts_the_catalog_names(self) -> None:
        """The analysis decides the two fact gates from the fact and value of the catalog."""
        inbound = capabilities.GATES[capabilities.Gate.TARGET_USES_IAM_INBOUND_AUTH]
        has_role = capabilities.GATES[capabilities.Gate.TARGET_HAS_EXECUTION_ROLE]

        assert (inbound.fact, inbound.value) == (
            access_adapters.INBOUND_AUTH_FACT,
            access_adapters.IAM_INBOUND_AUTH,
        )
        assert (has_role.fact, has_role.value) == (access_adapters.HAS_EXECUTION_ROLE_FACT, True)
        assert {gate.value for gate in Gate} <= {gate.value for gate in capabilities.Gate}

    def test_an_open_point_becomes_an_assumption_that_names_it(self) -> None:
        for assumed in capabilities.ASSUMED:
            assert access_catalog.open_question(assumed) == PathAssumption(
                AssumptionKind.OPEN_QUESTION, assumed.id, assumed.text
            )


class TestWhereAnActionIsAsked:
    def places(self, capability: str, kind: str) -> list[tuple[str, str, int]]:
        return [
            (place.relation.value, str(place.suffix) if place.suffix else "", place.keep)
            for place in BY_ID[capability].places(kind)
        ]

    def test_a_runtime_and_its_endpoint(self) -> None:
        assert self.places("runtime.invoke", "runtime") == [
            ("itself", "", 0),
            ("under", "/runtime-endpoint/<unresolved>", 0),
        ]
        # control.tamper asks an update on the runtime alone
        assert self.places("control.tamper", "runtime") == [("itself", "", 0)]

    def test_the_objects_of_a_bucket_and_not_the_bucket(self) -> None:
        assert self.places("data.read", "aws_s3_bucket") == [("under", "/<unresolved>", 0)]
        assert self.places("data.read", "aws_dynamodb_table") == [("itself", "", 0)]

    def test_a_policy_and_the_engine_above_it(self) -> None:
        assert self.places("control.tamper", "policy") == [("itself", "", 0), ("above", "", 2)]
        assert self.places("identity.mint_user_token", "workload_identity") == [
            ("itself", "", 0),
            ("above", "", 2),
        ]

    def test_a_kind_the_capability_does_not_name_is_asked_as_itself(self) -> None:
        assert BY_ID["memory.read"].places("no_such_kind") == (access.THE_TARGET,)
        assert BY_ID["memory.read"].needs("no_such_kind") == ()
        assert BY_ID["memory.read"].assumed("no_such_kind") is None

    def test_an_action_counts_only_on_the_kind_it_applies_to(self) -> None:
        read = BY_ID["data.read"]
        (bucket,) = read.needs("aws_s3_bucket")
        (table,) = read.needs("aws_dynamodb_table")

        assert bucket.actions == ("s3:GetObject",)
        assert "s3:GetObject" not in table.actions and "dynamodb:GetItem" in table.actions
        (engine,) = BY_ID["control.tamper"].needs("policy_engine")
        assert engine.actions == (f"{AC}:UpdatePolicyEngine", f"{AC}:CreatePolicy")

    def test_what_is_needed_beside_the_target(self) -> None:
        (way,) = BY_ID["image.pull"].ways
        (token,) = way
        assert token.any_of == ("ecr:GetAuthorizationToken",)
        assert [str(resource) for resource in token.resources] == ["*"]
        assert token.unlisted is None

        create, *_ = BY_ID[capabilities.PASS_ROLE_CREATE].ways[2]
        assert create.any_of == (f"{AC}:CreateCodeInterpreter",)
        assert [str(resource) for resource in create.resources] == [
            arn(AC, "code-interpreter-custom/<unresolved>")
        ]
        assert create.unlisted is not None
        assert create.unlisted.subject == "unlisted-action-scoped-grant"

    def test_an_update_that_names_a_role(self) -> None:
        (gateway,) = BY_ID["control.tamper"].needs("gateway")

        assert gateway.with_pass_role == (f"{AC}:UpdateGateway",)
        assert gateway.without_pass_role is not None
        assert gateway.without_pass_role.subject == "update-without-pass-role"
        (memory,) = BY_ID["control.tamper"].needs("memory")
        assert memory.with_pass_role == ()


def kind_of_arn(capability: str, text: PolicyValue | str) -> str | None:
    """The kind of external target a literal ARN is for a capability of the real catalog."""
    partition = iam.Binding(iam_roles.PARTITION_REFERENCE, "aws")
    questions = access_iam.Questions(iam.Premises(bindings=(partition,)))
    return access_reach.external_kind(
        BY_ID[capability], PolicyValue.wrap(text), questions, iam.StepBudget()
    )


class TestALiteralArn:
    """A resource named by text is a target only when it has the form of one."""

    @pytest.mark.parametrize(
        ("capability", "text", "kind"),
        [
            ("memory.read", f"arn:aws:{AC}:us-east-1:111122223333:memory/notes-Ab12", "memory"),
            ("memory.read", f"arn:aws:{AC}:us-east-1:111122223333:runtime/a-Ab12", None),
            (
                "secrets.read",
                "arn:aws:secretsmanager:eu-west-1:111122223333:secret:db-AbCdEf",
                "aws_secretsmanager_secret",
            ),
            # Another partition than the one the input is in is never reached
            ("memory.read", f"arn:aws-cn:{AC}:cn-north-1:111122223333:memory/notes-Ab12", None),
            (
                "image.pull",
                "arn:aws:ecr:us-east-1:111122223333:repository/team/app",
                "aws_ecr_repository",
            ),
            # Text that can name a bucket. What is read are its objects: the place the
            # action is asked on decides that the bucket itself grants nothing
            ("data.read", "arn:aws:s3:::partner-data/reports/q1.csv", "aws_s3_bucket"),
            ("data.read", "arn:aws:s3:::partner-data", "aws_s3_bucket"),
            ("data.read", "arn:aws:sqs:us-east-1:111122223333:partner-data", None),
            (
                "data.read",
                "arn:aws:dynamodb:us-east-1:111122223333:table/orders",
                "aws_dynamodb_table",
            ),
            (
                "identity.mint_user_token",
                f"arn:aws:{AC}:us-east-1:111122223333:workload-identity-directory/default",
                None,
            ),
            (
                "identity.mint_user_token",
                f"arn:aws:{AC}:us-east-1:111122223333:workload-identity-directory/default/"
                "workload-identity/support",
                "workload_identity",
            ),
            ("runtime.exec", f"arn:aws:{AC}:us-east-1:111122223333:harness/h-Ab12", "harness"),
            ("runtime.exec", f"arn:aws:{AC}:us-east-1:111122223333:runtime/r-Ab12", "runtime"),
            (
                "runtime.exec",
                f"arn:aws:{AC}:us-east-1:111122223333:runtime/r-Ab12/runtime-endpoint/live",
                "runtime",
            ),
            ("sts.assume", "arn:aws:iam::111122223333:role/service/deploy", "aws_iam_role"),
            ("sts.assume", "arn:aws:iam::111122223333:user/deploy", None),
            ("sts.assume", "not an arn", None),
        ],
    )
    def test_its_kind(self, capability: str, text: str, kind: str | None) -> None:
        assert kind_of_arn(capability, text) == kind

    @pytest.mark.parametrize(
        ("capability", "service", "resource", "kind"),
        [
            ("secrets.read", "secretsmanager", "secret:db-AbCdEf", "aws_secretsmanager_secret"),
            ("memory.read", AC, "memory/notes-Ab12", "memory"),
            ("memory.read", AC, "gateway/partner-Ab12", None),
            ("gateway.invoke", AC, "gateway/partner-Ab12", "gateway"),
            ("runtime.exec", AC, "harness/h-Ab12", "harness"),
        ],
    )
    def test_an_arn_written_with_the_references_of_the_stack_is_read_as_the_same_arn(
        self, capability: str, service: str, resource: str, kind: str | None
    ) -> None:
        """``Fn::Sub`` with the partition, region and account: no text for a pattern to read."""
        written = PolicyValue.of(
            "arn:",
            iam_roles.pseudo_parameter_segment("AWS::Partition"),
            f":{service}:",
            iam_roles.pseudo_parameter_segment("AWS::Region"),
            ":",
            iam_roles.pseudo_parameter_segment("AWS::AccountId"),
            f":{resource}",
        )

        assert str(written) == arn(service, resource)
        assert kind_of_arn(capability, written) == kind

    def test_a_kind_without_a_known_arn_form_is_not_ruled_out(self) -> None:
        class NoForm:
            target_kinds = ("thing",)

            def probe(self, kind: str) -> PolicyValue | None:
                return None

        questions = access_iam.Questions(iam.Premises())
        unknown: Any = NoForm()

        assert (
            access_reach.external_kind(
                unknown, PolicyValue.known("arn:aws:x:::y"), questions, iam.StepBudget()
            )
            == "thing"
        )


class TestTheProvenanceOfAFamily:
    """A family is live-proven only when every member is; the members that are come second."""

    @pytest.fixture(autouse=True)
    def fresh(self) -> Any:
        yield
        access_catalog.adapted.cache_clear()

    def mark(self, monkeypatch: pytest.MonkeyPatch, provenance: dict[str, Any]) -> None:
        entries = tuple(
            dataclasses.replace(item, provenance=provenance[item.id])
            if item.id in provenance
            else item
            for item in capabilities.CAPABILITIES
        )
        monkeypatch.setattr(capabilities, "CAPABILITIES", entries)
        access_catalog.adapted.cache_clear()

    def family_metadata(self) -> Any:
        return access_catalog.adapted().get(capabilities.PASS_ROLE_CREATE).metadata  # type: ignore[union-attr]

    def test_a_family_with_one_live_proven_member_is_docs_derived_and_names_it(self) -> None:
        metadata = BY_ID[capabilities.PASS_ROLE_CREATE].metadata

        assert metadata["provenance"] == "docs-derived"
        assert metadata["live_proven_ways"] == ["iam.pass_role_create.code_interpreter"]
        assert metadata["ways"] == [
            item.id for item in capabilities.members("iam.pass_role_create")
        ]

    def test_a_family_whose_members_are_all_docs_derived_has_no_such_key(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        docs = capabilities.Provenance.DOCS_DERIVED
        self.mark(monkeypatch, {"iam.pass_role_create.code_interpreter": docs})

        metadata = self.family_metadata()

        assert metadata["provenance"] == "docs-derived"
        assert "live_proven_ways" not in metadata

    def test_a_family_whose_members_are_all_live_proven_is_live_proven_and_has_no_such_key(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        live = capabilities.Provenance.LIVE_PROVEN
        self.mark(
            monkeypatch,
            {item.id: live for item in capabilities.members("iam.pass_role_create")},
        )

        metadata = self.family_metadata()

        assert metadata["provenance"] == "live-proven"
        assert "live_proven_ways" not in metadata

    def test_the_live_proven_members_are_listed_in_catalog_order(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        live = capabilities.Provenance.LIVE_PROVEN
        self.mark(
            monkeypatch,
            {"iam.pass_role_create.browser": live, "iam.pass_role_create.runtime": live},
        )

        metadata = self.family_metadata()

        assert metadata["provenance"] == "docs-derived"
        assert metadata["live_proven_ways"] == [
            "iam.pass_role_create.runtime",
            "iam.pass_role_create.code_interpreter",
            "iam.pass_role_create.browser",
        ]

    def test_a_capability_that_is_no_family_keeps_its_own_value_and_gets_no_new_key(self) -> None:
        proven = BY_ID["runtime.invoke"].metadata
        unproven = BY_ID["memory.read"].metadata

        assert proven["provenance"] == "live-proven"
        assert unproven["provenance"] == "docs-derived"
        assert "live_proven_ways" not in proven
        assert "live_proven_ways" not in unproven

    def test_the_proven_members_are_the_familys_whichever_way_the_finding_rests_on(self) -> None:
        """``live_proven_ways`` lists the family's proven members, not the finding's own ways.

        The grants below hold only the browser way, and the finding still lists the code
        interpreter member, which the role holds no action of.
        """
        browser = [
            "bedrock-agentcore:CreateBrowser",
            "bedrock-agentcore:StartBrowserSession",
            "bedrock-agentcore:ConnectBrowserAutomationStream",
        ]
        stack = {
            "Vault": SECRET,
            "Pipeline": role(READS_SECRET),
            "Intake": role(
                allow(
                    "iam:PassRole",
                    {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/*"},
                ),
                allow(browser, "*"),
            ),
            "Runtime": runtime("Intake"),
        }

        findings = [
            threat
            for threat in scan(stack).threats
            if threat.rule_id == "AGENTCORE_UNSCOPED_IAM_PASS_ROLE_CREATE"
        ]

        assert len(findings) == 1
        evidence = findings[0].description
        assert "bedrock-agentcore:CreateBrowser on" in evidence
        assert "bedrock-agentcore:CreateCodeInterpreter on" not in evidence
        assert findings[0].metadata["provenance"] == "docs-derived"
        assert findings[0].metadata["live_proven_ways"] == ["iam.pass_role_create.code_interpreter"]


class TestAnEntryTheShapeCannotCarry:
    def replaced(self, monkeypatch: pytest.MonkeyPatch, capability_id: str, **changes: Any) -> None:
        entries = tuple(
            dataclasses.replace(item, **changes) if item.id == capability_id else item
            for item in capabilities.CAPABILITIES
        )
        monkeypatch.setattr(capabilities, "CAPABILITIES", entries)
        access_catalog.adapted.cache_clear()

    @pytest.fixture(autouse=True)
    def fresh(self) -> Any:
        yield
        access_catalog.adapted.cache_clear()

    def test_members_of_a_family_that_differ_in_their_target(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        secret = capabilities.capability("secrets.read").targets
        self.replaced(monkeypatch, "iam.pass_role_create.browser", targets=secret)

        with pytest.raises(CatalogShapeError, match="differ in their targets"):
            access_catalog.adapted()

    def test_a_capability_that_asks_for_nothing_on_its_target(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        elsewhere = capabilities.Requirement(
            ("ecr:GetAuthorizationToken",), capabilities.On.ANY_RESOURCE
        )
        self.replaced(monkeypatch, "image.pull", needs=(elsewhere,))

        with pytest.raises(CatalogShapeError, match="asks for nothing on its target"):
            access_catalog.adapted()

    def test_the_catalog_as_it_is_adapts(self) -> None:
        access_catalog.adapted.cache_clear()

        assert len(access_catalog.adapted().capabilities()) == 19


# -- The ARN of a node, written out ---------------------------------------------------------


def template(resources: dict[str, Any], **sections: Any) -> InfraGraph:
    parsed = CloudFormationParser(resolve=True).parse({"Resources": resources, **sections})
    return InfraGraph.from_parsed(parsed)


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


def role(*statements: dict[str, Any], **properties: Any) -> dict[str, Any]:
    stated: dict[str, Any] = {"AssumeRolePolicyDocument": TRUST, **properties}
    if statements:
        document = {"Version": "2012-10-17", "Statement": list(statements)}
        stated["Policies"] = [{"PolicyName": "p", "PolicyDocument": document}]
    return {"Type": "AWS::IAM::Role", "Properties": stated}


def allow(actions: Any, resources: Any, **more: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": actions, "Resource": resources, **more}


def sub(resource: str, service: str = AC) -> dict[str, str]:
    """An ARN pattern written with the pseudo parameters of the stack."""
    place = "${AWS::Region}:${AWS::AccountId}"
    return {"Fn::Sub": f"arn:${{AWS::Partition}}:{service}:{place}:{resource}"}


def runtime(role_id: str, **properties: Any) -> dict[str, Any]:
    stated = {"AgentRuntimeName": "agent", "RoleArn": {"Fn::GetAtt": [role_id, "Arn"]}}
    return {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": {**stated, **properties}}


@pytest.fixture(scope="module")
def graph() -> InfraGraph:
    return template(
        TestTheArnWrittenOut.RESOURCES, Parameters={"PathParameter": {"Type": "String"}}
    )


class TestTheArnWrittenOut:
    RESOURCES: dict[str, Any] = {
        "Role": role(),
        "Pathed": role(Path="/service/", RoleName="deploy"),
        "Unpathed": role(Path={"Ref": "PathParameter"}),
        "Managed": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {"PolicyDocument": TRUST}},
        "ManagedPathed": {
            "Type": "AWS::IAM::ManagedPolicy",
            "Properties": {"PolicyDocument": TRUST, "Path": "/teams/data/"},
        },
        "Agent": runtime("Role"),
        "Live": {
            "Type": "AWS::BedrockAgentCore::RuntimeEndpoint",
            "Properties": {
                "Name": "live",
                "AgentRuntimeId": {"Fn::GetAtt": ["Agent", "AgentRuntimeId"]},
            },
        },
        "Notes": {"Type": "AWS::BedrockAgentCore::Memory", "Properties": {"Name": "notes"}},
        "Engine": {"Type": "AWS::BedrockAgentCore::PolicyEngine", "Properties": {"Name": "e"}},
        "Rule": {
            "Type": "AWS::BedrockAgentCore::Policy",
            "Properties": {
                "Name": "r",
                "PolicyEngineId": {"Fn::GetAtt": ["Engine", "PolicyEngineId"]},
            },
        },
        "Orphan": {"Type": "AWS::BedrockAgentCore::Policy", "Properties": {"Name": "o"}},
        "Images": {"Type": "AWS::ECR::Repository", "Properties": {"RepositoryName": "team/app"}},
        "Vault": {"Type": "AWS::SecretsManager::Secret", "Properties": {}},
        "Data": {"Type": "AWS::S3::Bucket", "Properties": {}},
        "Lookup": {"Type": "AWS::Lambda::Function", "Properties": {}},
        "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
        "Target": {"Type": "AWS::BedrockAgentCore::GatewayTarget", "Properties": {"Name": "t"}},
    }

    @pytest.mark.parametrize(
        ("address", "written"),
        [
            ("Agent", arn(AC, "runtime/<node:Agent#id>")),
            ("Live", arn(AC, "runtime/<node:Agent#id>/runtime-endpoint/<node:Live#name>")),
            ("Notes", arn(AC, "memory/<node:Notes#id>")),
            ("Engine", arn(AC, "policy-engine/<node:Engine#id>")),
            ("Rule", arn(AC, "policy-engine/<node:Engine#id>/policy/<node:Rule#id>")),
            # A policy whose engine the input does not name lies under some engine
            ("Orphan", arn(AC, "policy-engine/<unresolved>/policy/<node:Orphan#id>")),
            ("Images", arn("ecr", "repository/<node:Images#name>")),
            ("Vault", arn("secretsmanager", "secret:<node:Vault#id>")),
            ("Data", "arn:<pseudo:AWS::Partition>:s3:::<node:Data#name>"),
            ("Lookup", arn("lambda", "function:<node:Lookup#name>")),
            (
                "Role",
                "arn:<pseudo:AWS::Partition>:iam::<pseudo:AWS::AccountId>:role/<node:Role#name>",
            ),
            (
                "Pathed",
                "arn:<pseudo:AWS::Partition>:iam::<pseudo:AWS::AccountId>:role/service/"
                "<node:Pathed#name>",
            ),
            (
                "Managed",
                "arn:<pseudo:AWS::Partition>:iam::<pseudo:AWS::AccountId>:policy/<node:Managed#name>",
            ),
            (
                "ManagedPathed",
                "arn:<pseudo:AWS::Partition>:iam::<pseudo:AWS::AccountId>:policy/teams/data/"
                "<node:ManagedPathed#name>",
            ),
        ],
    )
    def test_each_kind_of_node(self, graph: InfraGraph, address: str, written: str) -> None:
        arns = access_adapters.RoleArns()
        node = only_scope(graph).nodes[address]

        assert str(arns.spelled(node)) == written
        assert str(arns.arn(node)) == f"<node:{address}#arn>"
        (bound,) = [b for b in arns.bindings([node]) if b.ref == f"node:{address}#arn"]
        assert str(bound.text) == written

    @pytest.mark.parametrize("address", ["Unpathed", "Queue", "Target"])
    def test_a_node_whose_arn_cannot_be_written_out_keeps_what_it_has(
        self, graph: InfraGraph, address: str
    ) -> None:
        """A role whose path is not text, a type without a format, a resource without an ARN."""
        arns = access_adapters.RoleArns()
        node = only_scope(graph).nodes[address]

        assert arns.spelled(node) == arns.arn(node)
        assert [b for b in arns.bindings([node]) if b.ref.endswith("#arn")] == []

    def test_a_name_the_input_states_is_bound_to_its_text(self, graph: InfraGraph) -> None:
        arns = access_adapters.RoleArns()
        bound = {
            binding.ref: binding.text
            for binding in arns.bindings(
                [only_scope(graph).nodes[a] for a in ("Images", "Pathed", "Role")]
            )
        }

        assert bound["node:Images#name"] == "team/app"
        assert bound["node:Pathed#name"] == "deploy"
        # A name CloudFormation generates is not in the template
        assert "node:Role#name" not in bound

    def test_a_wildcard_of_the_stack_covers_its_node_for_certain(self, graph: InfraGraph) -> None:
        premises = access.analysis_premises(only_scope(graph))
        document = iam.parse_policy(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": f"{AC}:GetEvent", "Resource": "*"}],
            }
        )
        wildcard = PolicyValue.of(
            "arn:",
            access_adapters.spelled("${Partition}").segments[0],
            f":{AC}:",
            access_adapters.spelled("${Region}").segments[0],
            ":",
            access_adapters.spelled("${Account}").segments[0],
            ":memory/*",
        )
        node = only_scope(graph).nodes["Notes"]

        assert iam.match_arn(wildcard, access_adapters.RoleArns().arn(node)) is iam.Tri.MAYBE
        decision = iam.decide(
            iam.PolicySet(identity=(document,)),
            f"{AC}:GetEvent",
            access_adapters.RoleArns().arn(node),
            premises=premises,
        )
        assert decision.certainty is iam.Certainty.DEFINITE

    def test_a_plan_binds_the_names_it_knows(self) -> None:
        plan = {
            "format_version": "1.2",
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_ecr_repository.app",
                            "mode": "managed",
                            "type": "aws_ecr_repository",
                            "name": "app",
                            "values": {"name": "team/app"},
                        }
                    ]
                }
            },
            "resource_changes": [
                {
                    "address": "aws_ecr_repository.app",
                    "change": {"actions": ["create"], "after": {}, "after_unknown": {"arn": True}},
                }
            ],
            "configuration": {"root_module": {"resources": []}},
        }
        graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(plan))
        bound = {b.ref: str(b.text) for b in access.analysis_premises(only_scope(graph)).bindings}

        assert bound["node:aws_ecr_repository.app#name"] == "team/app"
        assert bound["node:aws_ecr_repository.app#arn"] == arn(
            "ecr", "repository/<node:aws_ecr_repository.app#name>"
        )


class TestCuttingAnArn:
    def test_what_a_policy_lies_under(self) -> None:
        written = access_adapters.spelled(
            "arn:${Partition}:bedrock-agentcore:${Region}:${Account}:policy-engine/${E}/policy/${P}"
        )

        above = access_adapters.cut_above(written, 2)

        assert str(above) == arn(AC, "policy-engine/<unresolved>")

    def test_text_is_cut_where_it_stands(self) -> None:
        literal = PolicyValue.known(f"arn:aws:{AC}:us-east-1:111122223333:token-vault/default/x/y")

        assert str(access_adapters.cut_above(literal, 2)) == (
            f"arn:aws:{AC}:us-east-1:111122223333:token-vault/default"
        )

    def test_an_arn_that_is_one_reference_or_too_short_has_no_part_to_cut_at(self) -> None:
        reference = PolicyValue((access_adapters.ANONYMOUS,))
        short = PolicyValue.known(f"arn:aws:{AC}:us-east-1:111122223333:memory/m")

        assert access_adapters.cut_above(reference, 2) is None
        assert access_adapters.cut_above(short, 2) is None


# -- The real catalog on small stacks --------------------------------------------------------


def scan(resources: dict[str, Any], **sections: Any) -> ThreatReport:
    return HybridEngine().analyze(template(resources, **sections))


def paths(report: ThreatReport) -> dict[tuple[str, str, str], AgentPath]:
    return {
        (
            threat.agent_path.entry,
            threat.agent_path.target,
            threat.agent_path.capability,
        ): threat.agent_path
        for threat in report.threats
        if threat.agent_path is not None
    }


def rests_on(path: AgentPath) -> set[tuple[AssumptionKind, str]]:
    found = set()
    for hop in path.hops:
        found |= {(a.kind, a.subject) for a in hop.assumptions}
        found |= {(a.kind, a.subject) for grant in hop.evidence for a in grant.assumptions}
    return found


SECRET = {"Type": "AWS::SecretsManager::Secret", "Properties": {}}
READS_SECRET = allow("secretsmanager:GetSecretValue", {"Ref": "Vault"})


class TestAnActionWithoutAResourceType:
    """ConnectBrowserAutomationStream lists no resource type: on ``*`` it is certain."""

    def stack(self, stream_on: Any) -> dict[str, Any]:
        browser_arn = {"Fn::GetAtt": ["Portal", "BrowserArn"]}
        return {
            "Vault": SECRET,
            "PortalRole": role(READS_SECRET),
            "Portal": {
                "Type": "AWS::BedrockAgentCore::BrowserCustom",
                "Properties": {
                    "Name": "portal",
                    "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
                    "ExecutionRoleArn": {"Fn::GetAtt": ["PortalRole", "Arn"]},
                },
            },
            "AgentRole": role(
                allow(f"{AC}:StartBrowserSession", browser_arn),
                *(
                    [allow(f"{AC}:ConnectBrowserAutomationStream", stream_on)]
                    if stream_on is not None
                    else []
                ),
            ),
            "Agent": runtime("AgentRole"),
        }

    def test_on_every_resource_the_hop_is_definite(self) -> None:
        found = paths(scan(self.stack("*")))

        path = found[("Agent", "Vault", "secrets.read")]
        assert path.certainty.value == "definite"
        assert [hop.capability for hop in path.hops] == ["browser.drive", "secrets.read"]

    def test_on_the_arn_of_the_browser_it_rests_on_the_open_point(self) -> None:
        found = paths(scan(self.stack({"Fn::GetAtt": ["Portal", "BrowserArn"]})))

        path = found[("Agent", "Vault", "secrets.read")]
        assert path.certainty.value == "conditional"
        assert path.hops[0].certainty.value == "conditional"
        assert path.hops[1].certainty.value == "definite"
        assert rests_on(path) == {(AssumptionKind.OPEN_QUESTION, "unlisted-action-scoped-grant")}

    def test_without_the_action_there_is_no_hop(self) -> None:
        assert paths(scan(self.stack(None))) == {}

    def test_on_another_resource_there_is_no_hop(self) -> None:
        assert paths(scan(self.stack(sub("browser-custom/other-Ab12Cd34Ef")))) == {}


class TestAnUpdateThatNamesARole:
    """UpdateGateway always carries a role: certain only with iam:PassRole on that role.

    The role also holds CreateGateway on ``*``, which the service reference lists for
    the operation as well (``capabilities.FURTHER_ACTIONS``), so that iam:PassRole is
    what these tests vary.
    """

    def stack(self, *more: dict[str, Any]) -> dict[str, Any]:
        return {
            "GatewayRole": role(),
            "Tools": {
                "Type": "AWS::BedrockAgentCore::Gateway",
                "Properties": {
                    "Name": "tools",
                    "ProtocolType": "MCP",
                    "AuthorizerType": "AWS_IAM",
                    "RoleArn": {"Fn::GetAtt": ["GatewayRole", "Arn"]},
                },
            },
            "AgentRole": role(
                allow(f"{AC}:UpdateGateway", sub("gateway/*")),
                allow(f"{AC}:CreateGateway", "*"),
                *more,
            ),
            "Agent": runtime("AgentRole"),
        }

    def test_without_the_permission_to_pass_the_role_it_is_conditional(self) -> None:
        found = paths(scan(self.stack()))

        path = found[("Agent", "Tools", "control.tamper")]
        assert path.certainty.value == "conditional"
        assert rests_on(path) == {(AssumptionKind.OPEN_QUESTION, "update-without-pass-role")}
        assert [grant.action for grant in path.hops[0].evidence] == [
            f"{AC}:UpdateGateway",
            f"{AC}:CreateGateway",
        ]

    def test_with_it_the_path_is_definite_and_cites_both_grants(self) -> None:
        passes = allow("iam:PassRole", {"Fn::GetAtt": ["GatewayRole", "Arn"]})

        found = paths(scan(self.stack(passes)))

        path = found[("Agent", "Tools", "control.tamper")]
        assert path.certainty.value == "definite"
        assert [grant.action for grant in path.hops[0].evidence] == [
            f"{AC}:UpdateGateway",
            "iam:PassRole",
            f"{AC}:CreateGateway",
        ]

    def test_an_action_that_names_no_role_needs_no_such_permission(self) -> None:
        sync = f"{AC}:SynchronizeGatewayTargets"
        stack = self.stack(allow([f"{AC}:CreateGatewayTarget", sync], sub("gateway/*")))

        path = paths(scan(stack))[("Agent", "Tools", "control.tamper")]

        assert path.certainty.value == "definite"
        assert [grant.action for grant in path.hops[0].evidence] == [
            f"{AC}:CreateGatewayTarget",
            sync,
        ]


INVOKE = f"{AC}:InvokeAgentRuntime"
# The other permission the service reference lists for the operation, which only a call
# with a user id header needs (fact iam.agentcore.invoke-for-user)
FOR_USER = f"{AC}:InvokeAgentRuntimeForUser"


class TestTheResourcePolicyOfATarget:
    """A resource policy on the target can take away what the caller's role allows."""

    PIN = {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/gateway"}}

    def stack(self, *statements: dict[str, Any], on: Any = None, **more: Any) -> dict[str, Any]:
        resources: dict[str, Any] = {
            "CallerRole": role(allow(INVOKE, sub("runtime/*")), RoleName="caller"),
            "Caller": runtime("CallerRole"),
            "LedgerRole": role(RoleName="ledger"),
            "Ledger": runtime("LedgerRole"),
            **more,
        }
        if statements:
            document = {"Version": "2012-10-17", "Statement": list(statements)}
            attached = on if on is not None else {"Fn::GetAtt": ["Ledger", "AgentRuntimeArn"]}
            resources["LedgerPolicy"] = {
                "Type": "AWS::BedrockAgentCore::ResourcePolicy",
                "Properties": {"ResourceArn": attached, "Policy": json_text(document)},
            }
        return resources

    def invoke(self, report: ThreatReport) -> AgentPath | None:
        return paths(report).get(("Caller", "Ledger", "runtime.invoke"))

    def deny(self, **more: Any) -> dict[str, Any]:
        return {"Effect": "Deny", "Principal": "*", "Action": INVOKE, "Resource": "*", **more}

    def test_without_a_resource_policy_the_path_is_definite(self) -> None:
        path = self.invoke(scan(self.stack()))

        assert path is not None and path.certainty.value == "definite"

    def test_a_deny_for_everyone_closes_the_gate(self) -> None:
        assert self.invoke(scan(self.stack(self.deny()))) is None

    def test_a_deny_of_another_action_changes_nothing(self) -> None:
        other = {**self.deny(), "Action": f"{AC}:GetAgentCard"}

        path = self.invoke(scan(self.stack(other)))

        assert path is not None and path.certainty.value == "definite"

    def test_a_deny_of_the_action_only_some_calls_need_changes_nothing(self) -> None:
        """A call without the user id header does not need InvokeAgentRuntimeForUser.

        A Deny of a second permission in a target's resource policy is tested in
        test_access_further_actions.py.
        """
        further = {**self.deny(), "Action": FOR_USER}

        path = self.invoke(scan(self.stack(further)))

        assert path is not None and path.certainty.value == "definite"
        assert rests_on(path) == set()
        assert [grant.action for grant in path.hops[0].evidence] == [INVOKE]

    def test_a_pin_that_lets_another_role_in_closes_the_gate_for_this_one(self) -> None:
        """The form AWS documents: everyone is denied whose ARN is not the one listed."""
        assert self.invoke(scan(self.stack(self.deny(Condition=self.PIN)))) is None

    def test_a_pin_that_lets_this_role_in_has_no_effect_on_it(self) -> None:
        wide = {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/call*"}}

        path = self.invoke(scan(self.stack(self.deny(Condition=wide))))

        assert path is not None and path.certainty.value == "definite"

    def test_a_pin_that_names_this_role_in_some_account_may_let_it_in(self) -> None:
        """The account of the stack is not known: whether the listed role is this one is not."""
        named = {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/caller"}}

        path = self.invoke(scan(self.stack(self.deny(Condition=named))))

        assert path is not None and path.certainty.value == "conditional"
        # The statement it rests on is named, not only the target
        assert rests_on(path) == {(AssumptionKind.LIMITED_BY, "LedgerPolicy#Policy.Statement.0")}

    def test_a_pin_is_not_decided_for_a_role_whose_name_is_generated(self) -> None:
        stack = self.stack(self.deny(Condition=self.PIN))
        del stack["CallerRole"]["Properties"]["RoleName"]

        path = self.invoke(scan(stack))

        assert path is not None and path.certainty.value == "conditional"

    def test_a_deny_under_any_other_condition_may_apply(self) -> None:
        condition = {"StringEquals": {"aws:RequestedRegion": "eu-west-1"}}

        path = self.invoke(scan(self.stack(self.deny(Condition=condition))))

        assert path is not None and path.certainty.value == "conditional"
        assert rests_on(path) == {(AssumptionKind.LIMITED_BY, "LedgerPolicy#Policy.Statement.0")}

    def test_a_policy_that_cannot_be_read_may_deny(self) -> None:
        stack = self.stack(self.deny())
        stack["LedgerPolicy"]["Properties"]["Policy"] = {"Ref": "PolicyText"}

        report = scan(stack, Parameters={"PolicyText": {"Type": "String"}})

        path = self.invoke(report)
        assert path is not None and path.certainty.value == "conditional"
        assert rests_on(path) == {(AssumptionKind.LIMITED_BY, "LedgerPolicy#Policy")}

    def test_a_policy_on_an_endpoint_governs_its_runtime(self) -> None:
        endpoint = {
            "Type": "AWS::BedrockAgentCore::RuntimeEndpoint",
            "Properties": {
                "Name": "live",
                "AgentRuntimeId": {"Fn::GetAtt": ["Ledger", "AgentRuntimeId"]},
            },
        }
        attached = {"Fn::GetAtt": ["Live", "AgentRuntimeEndpointArn"]}

        assert self.invoke(scan(self.stack(self.deny(), on=attached, Live=endpoint))) is None

    def test_a_policy_attached_to_what_the_input_does_not_settle_may_be_here(self) -> None:
        report = scan(
            self.stack(self.deny(), on={"Ref": "SomeArn"}),
            Parameters={"SomeArn": {"Type": "String"}},
        )

        path = self.invoke(report)
        assert path is not None and path.certainty.value == "conditional"
        # Its Deny is of InvokeAgentRuntime alone, so it leaves the second permission
        assert rests_on(path) == {(AssumptionKind.LIMITED_BY, "LedgerPolicy#Policy")}
        (texts,) = {entry.text for hop in path.hops for entry in hop.assumptions}
        assert "does not settle what this resource policy is attached to" in texts

    def test_a_policy_that_allows_attached_to_what_the_input_does_not_settle_changes_nothing(
        self,
    ) -> None:
        allows = {"Effect": "Allow", "Principal": "*", "Action": INVOKE, "Resource": "*"}
        stack = self.stack(allows, on={"Ref": "SomeArn"})

        path = self.invoke(scan(stack, Parameters={"SomeArn": {"Type": "String"}}))

        assert path is not None and path.certainty.value == "definite"

    def test_a_policy_on_another_runtime_is_about_that_runtime(self) -> None:
        attached = {"Fn::GetAtt": ["Caller", "AgentRuntimeArn"]}

        path = self.invoke(scan(self.stack(self.deny(), on=attached)))

        assert path is not None and path.certainty.value == "definite"


class TestTheCallerPin:
    """The one Deny with a condition that is read: everyone whose ARN is not listed."""

    PIN = access_iam.CallerPin(
        capabilities.RESOURCE_POLICY.caller_pin_operators,
        capabilities.RESOURCE_POLICY.caller_pin_key,
    )
    CALLER = PolicyValue((Unresolved("node:CallerRole#arn", 5, literal=True),))
    OTHER = PolicyValue((Unresolved("node:OtherRole#arn", 5, literal=True),))

    def statement(self, values: Any, operator: str = "ArnNotEquals", **more: Any) -> Any:
        stated = {
            "Effect": "Deny",
            "Principal": "*",
            "Action": INVOKE,
            "Resource": "*",
            "Condition": {operator: {"aws:PrincipalArn": values}},
            **more,
        }
        document = iam.parse_policy({"Version": "2012-10-17", "Statement": [stated]})
        return document.statements[0]

    def premises(self, **names: str) -> iam.Premises:
        """Each role's ARN written out around its name; the names given are stated."""
        bindings = [iam.Binding(access.PARTITION_REFERENCE, "aws")]
        for address in ("CallerRole", "OtherRole"):
            written = access_adapters.spelled(
                "arn:${Partition}:iam::${Account}:role/${RoleName}",
                {"RoleName": Unresolved(f"node:{address}#name", 0, literal=True)},
            )
            bindings.append(iam.Binding(f"node:{address}#arn", written))
        bindings.extend(iam.Binding(f"node:{a}#name", text) for a, text in names.items())
        return iam.Premises(bindings=tuple(bindings))

    def applies(self, statement: Any, premises: iam.Premises | None = None) -> iam.Tri | None:
        given = premises if premises is not None else self.premises()
        bound = access_iam.bound_texts(given)
        return self.PIN.applies_to(statement, self.CALLER, bound, iam.StepBudget())

    def test_a_role_listed_by_the_same_reference_is_let_in(self) -> None:
        assert self.applies(self.statement(self.CALLER)) is iam.Tri.NO
        assert self.applies(self.statement([self.OTHER, self.CALLER])) is iam.Tri.NO

    def test_another_role_is_pinned_out_when_both_names_are_stated(self) -> None:
        stated = self.premises(CallerRole="caller", OtherRole="other")

        assert self.applies(self.statement(self.OTHER), stated) is iam.Tri.YES

    def test_another_role_whose_name_is_not_stated_may_be_this_one(self) -> None:
        """Two generated names are not known to differ: the pin is not decided."""
        assert self.applies(self.statement(self.OTHER)) is iam.Tri.MAYBE
        half = self.premises(CallerRole="caller")
        assert self.applies(self.statement(self.OTHER), half) is iam.Tri.MAYBE

    def test_text_meets_the_role_the_input_names(self) -> None:
        stated = self.premises(CallerRole="caller")
        account = "<pseudo:AWS::AccountId>"
        assert account in str(access_adapters.spelled("${Account}"))

        # Another name: for certain not this role, whatever the account
        gateway = self.statement("arn:aws:iam::123456789012:role/gateway")
        assert self.applies(gateway, stated) is iam.Tri.YES
        # The same name in an account that is text: the account of the stack is not known
        same = self.statement("arn:aws:iam::123456789012:role/caller")
        assert self.applies(same, stated) is iam.Tri.MAYBE
        # A pattern that covers every account
        wide = self.statement("arn:aws:iam::*:role/call*", "ArnNotLike")
        assert self.applies(wide, stated) is iam.Tri.NO
        # Another partition than the one of the deployment
        china = self.statement("arn:aws-cn:iam::*:role/caller", "ArnNotLike")
        assert self.applies(china, stated) is iam.Tri.YES

    @pytest.mark.parametrize(
        ("operator", "value", "listed"),
        [
            # The six fields, each matched by itself: listed for certain
            ("ArnNotLike", "arn:aws:iam::*:role/caller", iam.Tri.NO),
            ("ArnNotEquals", "arn:aws:iam::*:role/c?ller", iam.Tri.NO),
            ("ArnNotLike", "arn:aws:iam::*:role/*", iam.Tri.NO),
            # A wildcard that has to match a colon: it does in a Resource pattern, and the
            # ARN operators compare field by field, so it is not decided
            ("ArnNotLike", "arn:aws:iam::*", iam.Tri.MAYBE),
            ("ArnNotLike", "arn:aws:*:role/caller", iam.Tri.MAYBE),
            ("ArnNotLike", "arn:aws:iam:*/caller", iam.Tri.MAYBE),
            ("ArnNotLike", "*", iam.Tri.MAYBE),
            # No reading matches: the caller is pinned out
            ("ArnNotLike", "arn:aws:iam::*:role/other*", iam.Tri.YES),
            ("ArnNotLike", "arn:aws:iam::*:user/caller", iam.Tri.YES),
            # A glob over the whole text
            ("StringNotLike", "arn:aws:iam::*", iam.Tri.NO),
            ("StringNotLike", "*:role/caller", iam.Tri.NO),
            ("StringNotLike", "*:role/other", iam.Tri.YES),
        ],
    )
    def test_how_a_value_lists_the_caller_depends_on_the_operator(
        self, operator: str, value: str, listed: iam.Tri
    ) -> None:
        stated = self.premises(CallerRole="caller")

        assert self.applies(self.statement(value, operator), stated) is listed

    def test_text_that_is_compared_as_text_has_no_wildcard(self) -> None:
        """StringNotEquals with a ``*``: no role has that ARN, so no role is let in."""
        stated = self.premises(CallerRole="caller")
        wide = self.statement("arn:aws:iam::*:role/caller", "StringNotEquals")

        assert self.applies(wide, stated) is not iam.Tri.NO
        assert self.applies(self.statement(self.CALLER, "StringNotEquals"), stated) is iam.Tri.NO

    @pytest.mark.parametrize("operator", ["StringNotEquals", "StringNotLike", "ArnNotLikeIfExists"])
    def test_every_operator_of_the_catalog_is_a_pin(self, operator: str) -> None:
        assert self.applies(self.statement(self.CALLER, operator)) is iam.Tri.NO

    def test_a_set_qualifier_is_not_decided(self) -> None:
        qualified = self.statement(self.CALLER, "ForAnyValue:ArnNotEquals")

        assert self.applies(qualified) is iam.Tri.MAYBE

    def test_a_name_with_a_wildcard_is_not_written_into_a_pattern(self) -> None:
        """A bound text is no pattern: a role named with ``*`` stays what it was, unknown."""
        stated = self.premises(CallerRole="call*", OtherRole="call*")

        assert self.applies(self.statement(self.OTHER), stated) is iam.Tri.MAYBE

    @pytest.mark.parametrize(
        "changes",
        [
            {"Effect": "Allow"},
            {"Principal": {"AWS": "arn:aws:iam::123456789012:root"}},
            {"Condition": {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::1:role/x"}}},
            {"Condition": {"ArnNotEquals": {"aws:SourceArn": "arn:aws:iam::1:role/x"}}},
            {
                "Condition": {
                    "ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::1:role/x"},
                    "Bool": {"aws:SecureTransport": "true"},
                }
            },
        ],
        ids=["allow", "named-principal", "positive-operator", "another-key", "two-conditions"],
    )
    def test_any_other_statement_is_no_pin(self, changes: dict[str, Any]) -> None:
        assert self.applies(self.statement(self.CALLER, **changes)) is None


def json_text(document: dict[str, Any]) -> str:
    import json

    return json.dumps(document)


class TestATargetUnderACondition:
    CONDITIONS = {"Conditions": {"IsProd": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}}

    def stack(self, **conditions: str) -> dict[str, Any]:
        resources: dict[str, Any] = {
            "Notes": {"Type": "AWS::BedrockAgentCore::Memory", "Properties": {"Name": "notes"}},
            "AgentRole": role(allow(f"{AC}:GetEvent", sub("memory/*"))),
            "Agent": runtime("AgentRole"),
        }
        for address, condition in conditions.items():
            resources[address]["Condition"] = condition
        return resources

    def read(self, **conditions: str) -> AgentPath:
        report = scan(self.stack(**conditions), **self.CONDITIONS)
        return paths(report)[("Agent", "Notes", "memory.read")]

    def test_a_target_that_is_always_there_is_reached_for_certain(self) -> None:
        assert self.read().certainty.value == "definite"

    def test_a_target_under_a_condition_is_reached_conditionally(self) -> None:
        path = self.read(Notes="IsProd")

        assert path.certainty.value == "conditional"
        (assumption,) = path.hops[0].assumptions
        assert assumption.kind is AssumptionKind.CONDITIONAL_REFERENCE
        assert (
            assumption.text
            == "Notes is created only when the condition IsProd of the template holds."
        )

    def test_an_entry_under_a_condition_is_a_conditional_entry(self) -> None:
        graph = template(self.stack(Agent="IsProd"), **self.CONDITIONS)

        (entry,) = access.entry_points(only_scope(graph), only_scope(graph).roles)

        assert entry.certainty.value == "conditional"
        assert "Agent is created only when the condition IsProd" in entry.assumptions[0].text


class TestAnArnSomebodyTyped:
    """A grant on an ARN in text meets the node whose name the input states, and no other."""

    TYPED = "arn:aws:ecr:us-east-1:123456789012:repository/team/app"

    def stack(self, **app: Any) -> dict[str, Any]:
        pull = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        return {
            "App": {"Type": "AWS::ECR::Repository", "Properties": app},
            "Other": {
                "Type": "AWS::ECR::Repository",
                "Properties": {"RepositoryName": "team/other"},
            },
            "AgentRole": role(allow(pull, self.TYPED), allow("ecr:GetAuthorizationToken", "*")),
            "Agent": runtime("AgentRole"),
        }

    def reach(self, report: ThreatReport) -> list[tuple[str, str]]:
        (radius,) = report.agent_blast_radius
        return [(row.target, row.certainty.value) for row in radius.reach]

    def test_the_node_of_that_name_is_reached_if_the_stack_is_deployed_there(self) -> None:
        report = scan(self.stack(RepositoryName="team/app"))

        assert self.reach(report) == [("App", "conditional")]
        # A grant on exactly that repository, as one by reference is: no finding (F7)
        assert paths(report) == {}

    def test_on_a_role_two_agents_share_it_is_a_path_that_says_what_it_rests_on(self) -> None:
        stack = self.stack(RepositoryName="team/app")
        stack["Second"] = runtime("AgentRole")

        report = scan(stack)

        path = paths(report)[("Agent", "App", "image.pull")]
        assert path.certainty.value == "conditional"
        assert rests_on(path) == {
            (AssumptionKind.REFERENCE_VALUE, "pseudo:AWS::AccountId"),
            (AssumptionKind.REFERENCE_VALUE, "pseudo:AWS::Region"),
        }

    def test_a_node_whose_name_is_generated_may_be_the_one_and_the_arn_stands_for_itself(
        self,
    ) -> None:
        report = scan(self.stack())

        external = f"{access.EXTERNAL_TARGET_PREFIX}aws_ecr_repository:{self.TYPED}"
        assert self.reach(report) == [("App", "unknown"), (external, "conditional")]
        # One repository named by text, on a role one agent runs as: listed, no finding
        assert set(paths(report)) == set()

    def test_a_node_of_another_name_is_never_reached(self) -> None:
        for report in (scan(self.stack(RepositoryName="team/app")), scan(self.stack())):
            assert "Other" not in [target for target, _ in self.reach(report)]


class TestWhatAPlanDoesNotState:
    """Reach that rests on a value a plan reads and does not spell is listed, never dropped."""

    def test_an_endpoint_pattern_a_plan_cannot_show_is_unknown_reach(self) -> None:
        """runtime_exec: the role names the runtime and, by the same read, its endpoints."""
        report = support.report("runtime_exec", "plan.json")
        (ops,) = [
            radius
            for radius in report.agent_blast_radius
            if radius.agent == "aws_bedrockagentcore_agent_runtime.ops"
        ]

        assert [(row.capability, row.target, row.certainty.value) for row in ops.reach] == [
            ("runtime.exec", "aws_bedrockagentcore_agent_runtime.ledger", "unknown")
        ]
        assert not [threat for threat in report.threats if threat.agent_path is not None]

    def test_the_templates_state_it_and_give_the_path(self) -> None:
        for file in ("template.json", "template.yml"):
            report = support.report("runtime_exec", file)
            (found,) = [
                threat.agent_path for threat in report.threats if threat.agent_path is not None
            ]
            assert [hop.kind for hop in found.hops] == [HopKind.ASSUME, HopKind.ACCESS]
            assert found.certainty.value == "definite"


class TestTheHarnessIsAnOpenPoint:
    def test_a_command_on_a_harness_rests_on_the_open_point_of_the_catalog(self) -> None:
        report = support.report("harness", "template.json")
        (path,) = [threat.agent_path for threat in report.threats if threat.agent_path is not None]

        assert path.hops[0].capability == "runtime.exec"
        assert (AssumptionKind.OPEN_QUESTION, "command-on-harness-arn") in rests_on(path)
        assert Relation.ITSELF in {p.relation for p in BY_ID["runtime.exec"].places("harness")}

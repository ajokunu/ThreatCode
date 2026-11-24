"""The access analysis on the shapes of the plan's fixtures: the paths equal the expected set.

Each stack here is the in-memory twin of one fixture of ``tests/fixtures/agentcore``
(the list under "Fixtures" in ``plans/agentcore-attack-paths.md``), built with the
stand-ins of ``test_access_fakes``. What is compared is what the plan stores beside a
fixture: for every path its rule id, entry, target, hops and certainty, as one set, so
that a path too many fails a test as a path too few does.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from tests.test_agentcore.test_access_fakes import (
    AC,
    ACCOUNT,
    CATALOG,
    COMPUTED,
    ENDPOINT,
    EXEC,
    MEMORY_READ,
    MEMORY_WRITE,
    PARTITION,
    RECOVERED,
    REGION,
    SESSION,
    TAMPER,
    TRUSTS_LAMBDA,
    Cap,
    Catalog,
    Stack,
    _Binding,
    actions,
    allow,
    catalog_of,
    deny,
    direct,
    expected,
    gaps_of,
    paths_of,
    pattern,
    reach_of,
    run,
    trusting,
    under,
    unscoped_of,
)
from threatcode.agentcore import access, capabilities
from threatcode.agentcore.access import AccessAnalysis
from threatcode.iam.policy import PolicyValue
from threatcode.models.report import EntryKind, NotEvaluableReason
from threatcode.models.threat import AssumptionKind, HopKind, ReachCertainty, Severity

ASSUME = "sts:AssumeRole"


def further(action: str) -> list[str]:
    """What the service reference lists beside ``action`` and the catalog asks for too."""
    return [item.further for item in capabilities.second_permissions(action)]


Name = Callable[[str], str]

AWS_INTERPRETER = PolicyValue.of(
    "arn:", PARTITION, f":{AC}:", REGION, ":aws:code-interpreter/aws.codeinterpreter.v1"
)
INTERPRETER_EXTERNAL = (
    "external:code_interpreter:arn:<pseudo:AWS::Partition>:bedrock-agentcore:"
    "<pseudo:AWS::Region>:aws:code-interpreter/aws.codeinterpreter.v1"
)
LITERAL_ACCOUNT = "123456789012"
LITERAL_REGION = "us-east-1"


def same(name: str) -> str:
    return name


def toolkit(*, invoke_condition: bool = False) -> list[dict[str, object]]:
    """The statements the starter toolkit first shipped, written with the stack's references."""
    invoke = allow(
        actions("InvokeAgentRuntime", "InvokeAgentRuntimeForUser"),
        [pattern(AC, "runtime/*")],
        sid="BedrockAgentCoreRuntime",
    )
    if invoke_condition:
        invoke["Condition"] = {"StringEquals": {"aws:ResourceTag/team": "billing"}}
    return [
        allow(
            ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
            [pattern("ecr", "repository/*")],
            sid="ECRImageAccess",
        ),
        allow("ecr:GetAuthorizationToken", "*", sid="ECRTokenAccess"),
        invoke,
        allow(
            [*MEMORY_READ, *MEMORY_WRITE], [pattern(AC, "memory/*")], sid="BedrockAgentCoreMemory"
        ),
        allow(
            SESSION,
            [
                PolicyValue.of("arn:", PARTITION, f":{AC}:", REGION, ":aws:code-interpreter/*"),
                pattern(AC, "code-interpreter/*"),
                pattern(AC, "code-interpreter-custom/*"),
            ],
            sid="BedrockAgentCoreCodeInterpreter",
        ),
    ]


def two_agents(stack: Stack, n: Name, billing_role: str, support_role: str) -> None:
    """Two runtimes, each with its own memory and repository, and the reports interpreter."""
    stack.secret(n("Warehouse"))
    stack.role(
        n("InterpreterRole"),
        [allow("secretsmanager:GetSecretValue", [stack.arn(n("Warehouse"))])],
    )
    stack.interpreter(n("Reports"), n("InterpreterRole"))
    for agent, role in (("Billing", billing_role), ("Support", support_role)):
        stack.memory(n(f"{agent}Memory"))
        stack.repository(n(f"{agent}Repo"))
        stack.runtime(
            n(f"{agent}Runtime"), role, refers_to=[n(f"{agent}Memory"), n(f"{agent}Repo")]
        )


def shared_wildcard_role(
    n: Name = same,
    *,
    extra: list[dict[str, object]] | None = None,
    boundary: list[dict[str, object]] | None = None,
    invoke_condition: bool = False,
) -> Stack:
    stack = Stack()
    stack.role(n("AgentRole"), toolkit(invoke_condition=invoke_condition), boundary=boundary)
    two_agents(stack, n, n("AgentRole"), n("AgentRole"))
    if extra is not None:
        # The statement names a node, so it is written once the node exists
        stack.role(
            n("AgentRole"), [*toolkit(invoke_condition=invoke_condition), *extra], boundary=boundary
        )
    return stack


def ten_paths(n: Name = same, certainty: str = "definite") -> set[object]:
    """Both directions of invoke, memory read, memory write, image pull, and the interpreter."""
    found: set[object] = set()
    for agent, other in (("Billing", "Support"), ("Support", "Billing")):
        entry = n(f"{agent}Runtime")
        found.add(direct(entry, n(f"{other}Runtime"), "influence", "runtime.invoke", certainty))
        found.add(direct(entry, n(f"{other}Memory"), "access", "memory.read", certainty))
        found.add(direct(entry, n(f"{other}Memory"), "influence", "memory.write", certainty))
        found.add(direct(entry, n(f"{other}Repo"), "access", "image.pull", certainty))
        found.add(
            expected(
                entry,
                n("Warehouse"),
                (entry, n("Reports"), "assume", "interpreter.invoke"),
                (n("Reports"), n("Warehouse"), "access", "secrets.read"),
                certainty=certainty,
            )
        )
    return found


def scoped_roles(n: Name = same) -> Stack:
    stack = Stack()
    stack.memory(n("BillingMemory"))
    stack.repository(n("BillingRepo"))
    stack.memory(n("SupportMemory"))
    stack.repository(n("SupportRepo"))
    for agent in ("Billing", "Support"):
        stack.role(
            n(f"{agent}Role"),
            [
                allow(
                    ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
                    [stack.arn(n(f"{agent}Repo"))],
                ),
                allow("ecr:GetAuthorizationToken", "*"),
                allow([*MEMORY_READ, *MEMORY_WRITE], [stack.arn(n(f"{agent}Memory"))]),
                allow(SESSION, [AWS_INTERPRETER]),
            ],
        )
    two_agents(stack, n, n("BillingRole"), n("SupportRole"))
    return stack


class TestSharedWildcardRole:
    def test_the_ten_paths_and_nothing_else(self) -> None:
        analysis = run(shared_wildcard_role())

        assert paths_of(analysis) == ten_paths()
        assert gaps_of(analysis) == set()

    def test_one_role_level_finding_per_capability_held_on_a_wildcard(self) -> None:
        analysis = run(shared_wildcard_role())

        assert unscoped_of(analysis) == {
            ("AgentRole", capability, "definite")
            for capability in (
                "image.pull",
                "runtime.invoke",
                "memory.read",
                "memory.write",
                "interpreter.invoke",
            )
        }
        assert {grant.agents for grant in analysis.unscoped} == {
            ("BillingRuntime", "SupportRuntime")
        }

    def test_what_an_agent_reaches_of_its_own_is_inventory(self) -> None:
        analysis = run(shared_wildcard_role())
        radius = analysis.blast_radius[0]

        assert radius.agent == "BillingRuntime"
        assert radius.kind is EntryKind.RUNTIME
        assert radius.roles == ("AgentRole", "InterpreterRole")
        assert not radius.truncated
        own = {(row.capability, row.target) for row in radius.reach if row.own}
        assert own == {
            ("image.pull", "BillingRepo"),
            ("memory.read", "BillingMemory"),
            ("memory.write", "BillingMemory"),
            ("runtime.invoke", "BillingRuntime"),
        }
        assert all(row.threat_id == "" for row in radius.reach if row.own)

    def test_every_path_has_its_row_in_the_blast_radius(self) -> None:
        analysis = run(shared_wildcard_role())
        radius = analysis.blast_radius[0]
        reported = {(row.capability, row.target) for row in radius.reach if row.threat_id}

        assert reported == {
            (path.capability, path.target)
            for path in analysis.paths
            if path.entry == "BillingRuntime"
        }
        secret = next(row for row in radius.reach if row.target == "Warehouse")
        assert (secret.role, secret.hops) == ("InterpreterRole", 2)
        # Running code in the interpreter gains a role; that hop alone is inventory
        session = next(row for row in radius.reach if row.capability == "interpreter.invoke")
        assert (session.target, session.threat_id) == ("Reports", "")

    def test_the_evidence_names_the_statement_and_its_pattern(self) -> None:
        analysis = run(shared_wildcard_role())
        path = next(
            path
            for path in analysis.paths
            if (path.entry, path.capability) == ("BillingRuntime", "runtime.invoke")
        )
        (hop,) = path.hops
        evidence, *beside = hop.evidence

        assert [entry.action for entry in beside] == further(evidence.action)
        assert evidence.role == "AgentRole"
        assert evidence.policy == "AgentRole#Policies.0.PolicyDocument"
        assert (evidence.statement_index, evidence.sid) == (2, "BedrockAgentCoreRuntime")
        assert evidence.action == f"{AC}:InvokeAgentRuntime"
        assert evidence.resource.endswith(":runtime/*")
        assert evidence.assumptions == ()
        assert hop.assumptions == ()

    def test_the_token_action_on_every_resource_is_no_finding_of_its_own(self) -> None:
        # ecr:GetAuthorizationToken takes no resource, so * is the only way to grant it
        stack = Stack()
        stack.role("Role", [allow("ecr:GetAuthorizationToken", "*")])
        stack.repository("Repo")
        stack.runtime("Runtime", "Role")

        analysis = run(stack)

        assert paths_of(analysis) == set()
        assert unscoped_of(analysis) == set()
        assert reach_of(analysis, "Runtime") == set()


class TestScopedRoles:
    def test_no_path_and_no_role_level_finding(self) -> None:
        analysis = run(scoped_roles())

        assert paths_of(analysis) == set()
        assert unscoped_of(analysis) == set()
        assert gaps_of(analysis) == set()

    def test_what_each_agent_reaches_is_its_own(self) -> None:
        analysis = run(scoped_roles())

        assert reach_of(analysis, "BillingRuntime") == {
            ("image.pull", "BillingRepo", "definite"),
            ("memory.read", "BillingMemory", "definite"),
            ("memory.write", "BillingMemory", "definite"),
            # The AWS-owned interpreter, written out in full, is no custom interpreter:
            # its ARN has another form, so it is no target of the capability
        }
        assert analysis.blast_radius[0].roles == ("BillingRole",)

    def test_a_grant_on_one_node_is_not_asked_about_the_others(self) -> None:
        few = run(scoped_roles()).operations
        stack = scoped_roles()
        for index in range(20):
            stack.memory(f"Other{index}")
            stack.repository(f"OtherRepo{index}")

        assert run(stack).operations == few


class TestExplicitDeny:
    def stack(self) -> Stack:
        base = shared_wildcard_role()
        support = base.arn("SupportRuntime")
        return shared_wildcard_role(
            extra=[deny(actions("InvokeAgentRuntime"), [support, under(support, "/*")])]
        )

    def test_the_denied_path_is_gone_and_the_other_nine_stay_definite(self) -> None:
        analysis = run(self.stack())

        denied = direct("BillingRuntime", "SupportRuntime", "influence", "runtime.invoke")
        assert paths_of(analysis) == ten_paths() - {denied}

    def test_the_denied_reach_is_not_in_the_blast_radius_either(self) -> None:
        analysis = run(self.stack())

        invoked = {
            target
            for capability, target, _ in reach_of(analysis, "BillingRuntime")
            if capability == "runtime.invoke"
        }
        assert invoked == {"BillingRuntime"}

    def test_the_wildcard_grant_is_conditional_because_a_deny_covers_part_of_it(self) -> None:
        analysis = run(self.stack())
        grant = next(grant for grant in analysis.unscoped if grant.capability == "runtime.invoke")

        assert grant.certainty is ReachCertainty.CONDITIONAL
        evidence = grant.evidence[0]
        assert [entry.kind for entry in evidence.assumptions] == [AssumptionKind.LIMITED_BY]
        assert evidence.assumptions[0].subject == "AgentRole#Policies.0.PolicyDocument.Statement.5"

    def test_a_deny_under_a_condition_makes_the_path_conditional(self) -> None:
        base = shared_wildcard_role()
        support = base.arn("SupportRuntime")
        condition = {"Bool": {"aws:MultiFactorAuthPresent": "false"}}
        stack = shared_wildcard_role(
            extra=[deny(actions("InvokeAgentRuntime"), [support], Condition=condition)]
        )

        analysis = run(stack)

        weakened = direct(
            "BillingRuntime", "SupportRuntime", "influence", "runtime.invoke", "conditional"
        )
        definite = direct("BillingRuntime", "SupportRuntime", "influence", "runtime.invoke")
        assert paths_of(analysis) == ten_paths() - {definite} | {weakened}


class TestConditionalAllow:
    def test_only_the_two_invoke_paths_are_conditional(self) -> None:
        analysis = run(shared_wildcard_role(invoke_condition=True))

        want = ten_paths()
        for agent, other in (("Billing", "Support"), ("Support", "Billing")):
            entry, target = f"{agent}Runtime", f"{other}Runtime"
            want.remove(direct(entry, target, "influence", "runtime.invoke"))
            want.add(direct(entry, target, "influence", "runtime.invoke", "conditional"))
        assert paths_of(analysis) == want

    def test_the_condition_is_named(self) -> None:
        analysis = run(shared_wildcard_role(invoke_condition=True))
        path = next(path for path in analysis.paths if path.capability == "runtime.invoke")
        evidence = path.hops[0].evidence[0]
        (assumption,) = evidence.assumptions

        assert assumption.kind is AssumptionKind.CONDITION
        assert assumption.subject == "AgentRole#Policies.0.PolicyDocument.Statement.2"
        assert "aws:ResourceTag/team" in assumption.text
        assert ("AgentRole", "runtime.invoke", "conditional") in unscoped_of(analysis)


class TestPermissionsBoundary:
    """A boundary is one more set of statements that must allow (``threatcode.iam.evaluate``).

    One that allows a request for certain takes nothing from it, and the evidence names
    the statement of it that lets the grant through; one that only may allow it caps it
    at conditional and is named as what the grant is limited by; and one that cannot
    allow it removes it.
    """

    def stack(self, **condition: Any) -> Stack:
        boundary = [
            allow("ecr:*", "*", **condition),
            allow([*MEMORY_READ, *MEMORY_WRITE], "*", sid="UseMemory", **condition),
            allow("logs:*", "*"),
        ]
        return shared_wildcard_role(boundary=boundary)

    def expected(self, certainty: str) -> set[Any]:
        want = set()
        for agent, other in (("Billing", "Support"), ("Support", "Billing")):
            entry = f"{agent}Runtime"
            want.add(direct(entry, f"{other}Memory", "access", "memory.read", certainty))
            want.add(direct(entry, f"{other}Memory", "influence", "memory.write", certainty))
            want.add(direct(entry, f"{other}Repo", "access", "image.pull", certainty))
        return want

    def test_what_the_boundary_allows_for_certain_is_definite_and_the_rest_is_gone(
        self,
    ) -> None:
        analysis = run(self.stack())
        assert paths_of(analysis) == self.expected("definite")
        assert unscoped_of(analysis) == {
            ("AgentRole", "image.pull", "definite"),
            ("AgentRole", "memory.read", "definite"),
            ("AgentRole", "memory.write", "definite"),
        }

    def test_the_statement_of_the_boundary_that_lets_it_through_is_named(self) -> None:
        analysis = run(self.stack())
        path = next(path for path in analysis.paths if path.capability == "memory.read")
        (evidence,) = path.hops[0].evidence
        assert evidence.assumptions == ()
        assert evidence.boundary is not None
        assert (evidence.boundary.policy, evidence.boundary.statement_index) == (
            "AgentRole#PermissionsBoundary",
            1,
        )
        assert evidence.boundary.sid == "UseMemory"

    def test_what_the_boundary_only_may_allow_is_conditional(self) -> None:
        analysis = run(self.stack(Condition={"Bool": {"aws:SecureTransport": "true"}}))
        assert paths_of(analysis) == self.expected("conditional")
        assert unscoped_of(analysis) == {
            ("AgentRole", "image.pull", "conditional"),
            ("AgentRole", "memory.read", "conditional"),
            ("AgentRole", "memory.write", "conditional"),
        }

    def test_the_boundary_that_only_may_allow_is_named_as_what_the_grant_is_limited_by(
        self,
    ) -> None:
        analysis = run(self.stack(Condition={"Bool": {"aws:SecureTransport": "true"}}))
        path = next(path for path in analysis.paths if path.capability == "memory.read")
        (evidence,) = path.hops[0].evidence
        assert evidence.boundary is None
        assert [(entry.kind, entry.subject) for entry in evidence.assumptions] == [
            (AssumptionKind.LIMITED_BY, "AgentRole#PermissionsBoundary")
        ]


class TestComputedPolicy:
    def stack(self) -> Stack:
        stack = Stack()
        stack.memory("NotesMemory")
        stack.role("NotesRole", opaque=("the policy is a parameter of the stack",))
        stack.runtime("NotesRuntime", "NotesRole", refers_to=["NotesMemory"])
        stack.memory("OtherMemory")
        return stack

    def test_one_role_not_evaluable_and_no_path(self) -> None:
        analysis = run(self.stack())

        assert paths_of(analysis) == set()
        assert unscoped_of(analysis) == set()
        assert gaps_of(analysis) == {("NotesRole", "policy_opaque")}

    def test_nothing_is_taken_from_the_policy_that_could_not_be_read(self) -> None:
        analysis = run(self.stack())
        (radius,) = analysis.blast_radius

        assert radius.roles == ("NotesRole",)
        assert radius.reach == ()
        assert [gap.reason for gap in radius.not_evaluable] == [NotEvaluableReason.POLICY_OPAQUE]

    def test_what_the_readable_policies_allow_is_at_most_conditional(self) -> None:
        # The policy that could not be read may deny what the others allow
        stack = Stack()
        stack.memory("OtherMemory")
        stack.role(
            "NotesRole",
            [allow(MEMORY_READ, [pattern(AC, "memory/*")])],
            opaque=("the policy is a parameter of the stack",),
        )
        stack.runtime("NotesRuntime", "NotesRole")

        analysis = run(stack)

        assert paths_of(analysis) == {
            direct("NotesRuntime", "OtherMemory", "access", "memory.read", "conditional")
        }
        (evidence,) = analysis.paths[0].hops[0].evidence
        assert [entry.subject for entry in evidence.assumptions] == [
            "NotesRole#Policies.1.PolicyDocument"
        ]


def passrole_privesc() -> Stack:
    stack = Stack()
    stack.secret("LedgerSecret")
    stack.role(
        "PipelineRole", [allow("secretsmanager:GetSecretValue", [stack.arn("LedgerSecret")])]
    )
    stack.role(
        "IntakeRole",
        [
            allow("iam:PassRole", [pattern("iam", "role/*", region=False)]),
            allow(actions("CreateCodeInterpreter"), "*"),
            allow(SESSION, [pattern(AC, "code-interpreter-custom/*")]),
        ],
    )
    stack.runtime("IntakeRuntime", "IntakeRole")
    return stack


class TestPassRole:
    def test_the_passed_role_is_gained_and_what_it_reads_is_a_path(self) -> None:
        """Conditional: the role does not hold bedrock-agentcore:TagResource, which the
        service reference lists for CreateCodeInterpreter as well (stream ACCESS-9)."""
        analysis = run(passrole_privesc())

        capability = "iam.pass_role_create.code_interpreter"
        assert paths_of(analysis) == {
            expected(
                "IntakeRuntime",
                "LedgerSecret",
                ("IntakeRuntime", "PipelineRole", "assume", capability),
                ("PipelineRole", "LedgerSecret", "access", "secrets.read"),
                certainty="conditional",
            )
        }
        assert [entry.subject for entry in analysis.paths[0].hops[0].assumptions] == [
            "call-without-bedrock-agentcore-tagresource"
        ]
        assert unscoped_of(analysis) == {
            ("IntakeRole", capability, "conditional"),
            ("IntakeRole", "interpreter.invoke", "definite"),
        }
        assert analysis.blast_radius[0].roles == ("IntakeRole", "PipelineRole")

    def test_with_tag_resource_as_well_the_path_is_definite(self) -> None:
        stack = passrole_privesc()
        stack.role(
            "IntakeRole",
            [
                allow("iam:PassRole", [pattern("iam", "role/*", region=False)]),
                allow(actions("CreateCodeInterpreter", "TagResource"), "*"),
                allow(SESSION, [pattern(AC, "code-interpreter-custom/*")]),
            ],
        )
        analysis = run(stack)

        assert {path.certainty.value for path in analysis.paths} == {"definite"}
        assert analysis.paths[0].hops[0].assumptions == ()

    def test_the_hop_cites_every_leg(self) -> None:
        analysis = run(passrole_privesc())
        hop = analysis.paths[0].hops[0]

        cited = [(entry.role, entry.action, entry.resource) for entry in hop.evidence]
        role_pattern = "arn:<pseudo:AWS::Partition>:iam::<pseudo:AWS::AccountId>:role/*"
        interpreters = (
            "arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:"
            "<pseudo:AWS::AccountId>:code-interpreter-custom/*"
        )
        assert cited == [
            ("IntakeRole", "iam:PassRole", role_pattern),
            ("IntakeRole", f"{AC}:CreateCodeInterpreter", "*"),
            ("IntakeRole", f"{AC}:StartCodeInterpreterSession", interpreters),
            ("IntakeRole", f"{AC}:InvokeCodeInterpreter", interpreters),
            ("PipelineRole", "sts:AssumeRole", ""),
        ]
        assert hop.evidence[-1].policy == "PipelineRole#AssumeRolePolicyDocument"

    def test_passing_the_agents_own_role_gains_nothing(self) -> None:
        analysis = run(passrole_privesc())
        rows = {
            (row.capability, row.target, row.own, row.threat_id)
            for row in analysis.blast_radius[0].reach
            if row.capability.startswith("iam.pass_role_create")
        }

        capability = "iam.pass_role_create.code_interpreter"
        assert rows == {
            (capability, "IntakeRole", True, ""),
            (capability, "PipelineRole", False, ""),
        }

    def test_without_pass_role_there_is_no_hop(self) -> None:
        stack = passrole_privesc()
        stack.role(
            "IntakeRole",
            [
                allow(actions("CreateCodeInterpreter"), "*"),
                allow(SESSION, [pattern(AC, "code-interpreter-custom/*")]),
            ],
        )

        analysis = run(stack)

        assert paths_of(analysis) == set()
        assert ("IntakeRole", "interpreter.invoke", "definite") in unscoped_of(analysis)

    def test_a_create_action_granted_on_arn_patterns_only_is_not_granted(self) -> None:
        # The create action takes no resource type: a statement on ARN patterns does not allow it
        stack = passrole_privesc()
        stack.role(
            "IntakeRole",
            [
                allow("iam:PassRole", [pattern("iam", "role/*", region=False)]),
                allow(
                    [*actions("CreateCodeInterpreter"), *SESSION],
                    [pattern(AC, "code-interpreter-custom/*")],
                ),
            ],
        )

        analysis = run(stack)

        assert paths_of(analysis) == set()
        assert unscoped_of(analysis) == {("IntakeRole", "interpreter.invoke", "definite")}

    def test_a_role_that_does_not_trust_the_service_cannot_be_passed(self) -> None:
        stack = passrole_privesc()
        stack.role(
            "PipelineRole",
            [allow("secretsmanager:GetSecretValue", [stack.arn("LedgerSecret")])],
            trust=[TRUSTS_LAMBDA],
        )

        analysis = run(stack)

        assert paths_of(analysis) == set()
        targets = {
            row.target
            for row in analysis.blast_radius[0].reach
            if row.capability.startswith("iam.pass_role_create")
        }
        assert targets == {"IntakeRole"}

    def test_a_trust_under_a_condition_makes_the_path_conditional(self) -> None:
        stack = passrole_privesc()
        condition = {"StringEquals": {"aws:SourceAccount": LITERAL_ACCOUNT}}
        stack.role(
            "PipelineRole",
            [allow("secretsmanager:GetSecretValue", [stack.arn("LedgerSecret")])],
            trust=[trusting({"Service": "bedrock-agentcore.amazonaws.com"}, Condition=condition)],
        )

        analysis = run(stack)

        (path,) = analysis.paths
        assert path.certainty is ReachCertainty.CONDITIONAL
        trust = path.hops[0].evidence[-1]
        assert [entry.kind for entry in trust.assumptions] == [AssumptionKind.CONDITION]


def runtime_exec(
    *, inbound_auth: str = "aws_iam", wildcard: bool = False, shared: bool = False
) -> Stack:
    stack = Stack()
    stack.secret("LedgerSecret")
    stack.role("LedgerRole", [allow("secretsmanager:GetSecretValue", [stack.arn("LedgerSecret")])])
    ledger_role = "OpsRole" if shared else "LedgerRole"
    stack.runtime("LedgerRuntime", ledger_role, inbound_auth=inbound_auth)
    ledger = stack.arn("LedgerRuntime")
    scope = (
        [pattern(AC, "runtime/*")] if wildcard else [ledger, under(ledger, "/runtime-endpoint/*")]
    )
    stack.role("OpsRole", [allow(EXEC[0], scope)])
    stack.runtime("OpsRuntime", "OpsRole")
    return stack


EXEC_THEN_SECRET = expected(
    "OpsRuntime",
    "LedgerSecret",
    ("OpsRuntime", "LedgerRuntime", "assume", "runtime.exec"),
    ("LedgerRuntime", "LedgerSecret", "access", "secrets.read"),
)
EXEC_ALONE = direct("OpsRuntime", "LedgerRuntime", "assume", "runtime.exec")


class TestRuntimeExec:
    def test_a_command_in_another_runtime_gains_its_role(self) -> None:
        analysis = run(runtime_exec())

        assert paths_of(analysis) == {EXEC_THEN_SECRET}
        assert unscoped_of(analysis) == set()
        assert analysis.blast_radius[1].agent == "OpsRuntime"
        assert analysis.blast_radius[1].roles == ("OpsRole", "LedgerRole")

    def test_the_agent_that_reads_its_own_secret_raises_nothing(self) -> None:
        analysis = run(runtime_exec())

        assert reach_of(analysis, "LedgerRuntime") == {("secrets.read", "LedgerSecret", "definite")}
        assert not any(path.entry == "LedgerRuntime" for path in analysis.paths)

    def test_a_grant_scoped_to_the_runtime_is_asked_on_the_endpoint_too(self) -> None:
        analysis = run(runtime_exec())
        hop = analysis.paths[0].hops[0]

        assert [entry.resource.rsplit(">", 1)[-1] for entry in hop.evidence] == [
            "",
            "/runtime-endpoint/*",
        ]

    def test_a_grant_on_the_runtime_alone_does_not_reach_its_endpoint(self) -> None:
        stack = runtime_exec()
        stack.role("OpsRole", [allow(EXEC[0], [stack.arn("LedgerRuntime")])])

        analysis = run(stack)

        assert paths_of(analysis) == set()
        assert reach_of(analysis, "OpsRuntime") == set()

    def test_an_unscoped_grant_makes_the_command_a_finding_in_its_own_right(self) -> None:
        # Decision 2: the command runs code inside another agent, past its model and guardrails
        analysis = run(runtime_exec(wildcard=True))

        assert paths_of(analysis) == {EXEC_ALONE, EXEC_THEN_SECRET}
        assert unscoped_of(analysis) == {("OpsRole", "runtime.exec", "definite")}

    def test_a_shared_role_makes_the_command_a_finding_in_its_own_right(self) -> None:
        analysis = run(runtime_exec(shared=True))

        # Both agents run as the role, so the grant written for the ledger runtime is
        # one the operations agent holds on a runtime that is not its own
        assert paths_of(analysis) == {EXEC_ALONE}

    def test_a_session_on_an_interpreter_stays_inventory_whatever_the_scope(self) -> None:
        analysis = run(shared_wildcard_role())

        assert not any(path.capability == "interpreter.invoke" for path in analysis.paths)


class TestJwtRuntime:
    def test_a_runtime_with_jwt_inbound_auth_cannot_be_reached_with_iam(self) -> None:
        analysis = run(runtime_exec(inbound_auth="custom_jwt"))

        assert paths_of(analysis) == set()
        assert reach_of(analysis, "OpsRuntime") == set()

    def test_the_same_holds_for_a_wildcard_grant_and_for_invoke(self) -> None:
        stack = runtime_exec(inbound_auth="custom_jwt", wildcard=True)
        stack.role(
            "OpsRole",
            [
                allow(
                    [EXEC[0], *actions("InvokeAgentRuntime", "InvokeAgentRuntimeForUser")],
                    [pattern(AC, "runtime/*")],
                )
            ],
        )

        analysis = run(stack)

        assert paths_of(analysis) == set()
        assert reach_of(analysis, "OpsRuntime") == {
            ("runtime.exec", "OpsRuntime", "definite"),
            ("runtime.invoke", "OpsRuntime", "definite"),
        }

    def test_inbound_auth_that_is_not_known_makes_the_hop_conditional(self) -> None:
        analysis = run(runtime_exec(inbound_auth="unknown"))

        (path,) = analysis.paths
        assert path.certainty is ReachCertainty.CONDITIONAL
        (assumption,) = path.hops[0].assumptions
        assert (assumption.kind, assumption.subject) == (AssumptionKind.GATE, "LedgerRuntime")
        assert path.hops[1].certainty is ReachCertainty.DEFINITE


def with_session_resource(kind: str, *, has_role: bool | str | None = None) -> Stack:
    """An agent that may start a session on two resources, one with a role and one without."""
    stack = Stack()
    stack.secret("Secret")
    stack.role("ToolRole", [allow("secretsmanager:GetSecretValue", [stack.arn("Secret")])])
    add = stack.interpreter if kind == "interpreter" else stack.browser
    add("WithRole", "ToolRole", has_role=has_role)
    add("WithoutRole")
    resources = [stack.arn("WithRole"), stack.arn("WithoutRole")]
    if kind == "interpreter":
        statements = [allow(SESSION, resources)]
    else:
        statements = [
            allow(actions("StartBrowserSession"), resources),
            allow(actions("ConnectBrowserAutomationStream"), "*"),
        ]
    stack.role("AgentRole", statements)
    stack.runtime("Agent", "AgentRole")
    return stack


class TestInterpreterAndBrowser:
    def test_an_interpreter_with_a_role_gives_that_role(self) -> None:
        analysis = run(with_session_resource("interpreter"))

        assert paths_of(analysis) == {
            expected(
                "Agent",
                "Secret",
                ("Agent", "WithRole", "assume", "interpreter.invoke"),
                ("WithRole", "Secret", "access", "secrets.read"),
            )
        }
        assert unscoped_of(analysis) == set()

    def test_an_interpreter_without_a_role_has_nothing_to_give(self) -> None:
        analysis = run(with_session_resource("interpreter"))

        sessions = {
            target
            for capability, target, _ in reach_of(analysis, "Agent")
            if capability == "interpreter.invoke"
        }
        assert sessions == {"WithRole"}

    def test_a_browser_with_a_role_gives_that_role(self) -> None:
        analysis = run(with_session_resource("browser"))

        assert paths_of(analysis) == {
            expected(
                "Agent",
                "Secret",
                ("Agent", "WithRole", "assume", "browser.drive"),
                ("WithRole", "Secret", "access", "secrets.read"),
            )
        }
        # The stream action is granted on * because it takes no resource: no finding
        assert unscoped_of(analysis) == set()

    def test_a_browser_without_a_role_has_nothing_to_give(self) -> None:
        analysis = run(with_session_resource("browser"))

        driven = {
            target
            for capability, target, _ in reach_of(analysis, "Agent")
            if capability == "browser.drive"
        }
        assert driven == {"WithRole"}

    def test_without_the_stream_action_a_browser_cannot_be_driven(self) -> None:
        stack = with_session_resource("browser")
        stack.role(
            "AgentRole",
            [allow(actions("StartBrowserSession"), [stack.arn("WithRole")])],
        )

        assert paths_of(run(stack)) == set()

    def test_a_role_that_may_or_may_not_be_attached_makes_the_hop_conditional(self) -> None:
        analysis = run(with_session_resource("interpreter", has_role="unknown"))

        (path,) = analysis.paths
        assert path.certainty is ReachCertainty.CONDITIONAL
        assert [entry.kind for entry in path.hops[0].assumptions] == [AssumptionKind.GATE]


class TestLambdaTarget:
    def stack(self) -> Stack:
        stack = Stack()
        stack.secret("OrdersSecret")
        stack.role(
            "FunctionRole",
            [allow("secretsmanager:GetSecretValue", [stack.arn("OrdersSecret")])],
            trust=[TRUSTS_LAMBDA],
        )
        stack.function("LookupFunction", "FunctionRole")
        stack.gateway("ToolsGateway", inbound_auth="custom_jwt")
        stack.role(
            "DeployRole", [allow("lambda:UpdateFunctionCode", [stack.arn("LookupFunction")])]
        )
        stack.runtime("DeployRuntime", "DeployRole")
        return stack

    def test_changing_the_code_of_a_function_gains_its_role(self) -> None:
        analysis = run(self.stack())

        assert paths_of(analysis) == {
            expected(
                "DeployRuntime",
                "OrdersSecret",
                ("DeployRuntime", "LookupFunction", "assume", "lambda.modify"),
                ("LookupFunction", "OrdersSecret", "access", "secrets.read"),
            )
        }

    def test_a_gateway_with_inbound_auth_is_no_entry(self) -> None:
        analysis = run(self.stack())

        assert [entry.address for entry in analysis.entries] == ["DeployRuntime"]


class TestHarness:
    def stack(self) -> Stack:
        stack = Stack()
        stack.secret("ResearchSecret")
        stack.role(
            "HarnessRole", [allow("secretsmanager:GetSecretValue", [stack.arn("ResearchSecret")])]
        )
        stack.harness("ResearchHarness", "HarnessRole")
        stack.role("CoordinatorRole", [allow(EXEC, [stack.arn("ResearchHarness")])])
        stack.runtime("CoordinatorRuntime", "CoordinatorRole")
        return stack

    def test_a_command_in_a_harness_gains_its_role(self) -> None:
        analysis = run(self.stack())

        assert [(entry.address, entry.kind) for entry in analysis.entries] == [
            ("CoordinatorRuntime", EntryKind.RUNTIME),
            ("ResearchHarness", EntryKind.HARNESS),
        ]
        assert paths_of(analysis) == {
            expected(
                "CoordinatorRuntime",
                "ResearchSecret",
                ("CoordinatorRuntime", "ResearchHarness", "assume", "runtime.exec"),
                ("ResearchHarness", "ResearchSecret", "access", "secrets.read"),
            )
        }
        assert unscoped_of(analysis) == set()

    def test_the_harness_reads_its_own_secret_and_raises_nothing(self) -> None:
        analysis = run(self.stack())

        assert reach_of(analysis, "ResearchHarness") == {
            ("secrets.read", "ResearchSecret", "definite")
        }


def literal(service: str, resource: str) -> str:
    return f"arn:aws:{service}:{LITERAL_REGION}:{LITERAL_ACCOUNT}:{resource}"


class TestLiteralAccountAndRegion:
    """The role as the AWS documentation gives it: the account and the region written out."""

    def stack(self) -> Stack:
        stack = Stack()
        stack.repository("SupportRepo")
        stack.repository("PaymentsRepo")
        stack.role(
            "SupportRole",
            [
                allow(
                    ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
                    [literal("ecr", "repository/*")],
                ),
                allow("ecr:GetAuthorizationToken", "*"),
            ],
        )
        stack.runtime("SupportRuntime", "SupportRole", refers_to=["SupportRepo"])
        return stack

    def test_the_path_holds_only_if_the_stack_is_deployed_where_the_policy_says(self) -> None:
        analysis = run(self.stack())

        assert paths_of(analysis) == {
            direct("SupportRuntime", "PaymentsRepo", "access", "image.pull", "conditional")
        }
        evidence = analysis.paths[0].hops[0].evidence[0]
        assert [(entry.kind, entry.subject) for entry in evidence.assumptions] == [
            (AssumptionKind.REFERENCE_VALUE, "pseudo:AWS::Region"),
            (AssumptionKind.REFERENCE_VALUE, "pseudo:AWS::AccountId"),
        ]
        assert LITERAL_ACCOUNT in evidence.assumptions[1].text

    def test_the_grant_itself_is_on_a_wildcard_for_certain(self) -> None:
        assert unscoped_of(run(self.stack())) == {("SupportRole", "image.pull", "definite")}

    def test_two_partitions_in_one_input_make_the_partition_an_assumption(self) -> None:
        stack = self.stack()
        stack.role(
            "SupportRole",
            [
                allow(
                    ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
                    [
                        literal("ecr", "repository/*"),
                        f"arn:aws-cn:ecr:cn-north-1:{LITERAL_ACCOUNT}:repository/*",
                    ],
                ),
                allow("ecr:GetAuthorizationToken", "*"),
            ],
        )

        analysis = run(stack)

        # Two partitions are named, so neither is taken as the stack's own for certain:
        # the partition joins the assumptions
        evidence = analysis.paths[0].hops[0].evidence[0]
        assert [entry.subject for entry in evidence.assumptions] == [
            "pseudo:AWS::Partition",
            "pseudo:AWS::Region",
            "pseudo:AWS::AccountId",
        ]

    def test_the_one_partition_an_input_names_is_its_own(self) -> None:
        stack = self.stack()
        china = f"arn:aws-cn:ecr:cn-north-1:{LITERAL_ACCOUNT}:repository/*"
        stack.role(
            "SupportRole",
            [
                allow(["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"], [china]),
                allow("ecr:GetAuthorizationToken", "*"),
            ],
        )

        analysis = run(stack)

        # The only partition the input names is aws-cn, so that is where it is deployed:
        # a fact, not an assumption
        assert [entry.subject for entry in analysis.paths[0].hops[0].evidence[0].assumptions] == [
            "pseudo:AWS::Region",
            "pseudo:AWS::AccountId",
        ]

    def test_two_accounts_in_one_role_are_each_assumed_for_their_own_pattern(self) -> None:
        stack = Stack()
        stack.memory("Memory")
        stack.repository("Repo")
        other = "111122223333"
        stack.role(
            "Role",
            [
                allow(MEMORY_READ, [literal(AC, "memory/*")]),
                allow(
                    ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
                    [f"arn:aws:ecr:{LITERAL_REGION}:{other}:repository/*"],
                ),
                allow("ecr:GetAuthorizationToken", "*"),
            ],
        )
        stack.runtime("Runtime", "Role")

        analysis = run(stack)

        assert paths_of(analysis) == {
            direct("Runtime", "Memory", "access", "memory.read", "conditional"),
            direct("Runtime", "Repo", "access", "image.pull", "conditional"),
        }
        accounts = {
            path.capability: path.hops[0].evidence[0].assumptions[-1].text
            for path in analysis.paths
        }
        assert LITERAL_ACCOUNT in accounts["memory.read"]
        assert other in accounts["image.pull"]


class TestTerraformShape:
    """A plan: every binding of a resource to its role is a computed read."""

    def stack(self, *, recovered: bool = False) -> Stack:
        stack = Stack()
        stack.memory("billing_memory")
        stack.memory("support_memory")
        stack.role(
            "agent",
            [allow(MEMORY_READ, [literal(AC, "memory/*")])],
            assumptions=(RECOVERED,) if recovered else (),
        )
        for agent in ("billing", "support"):
            stack.runtime(
                agent, "agent", refers_to=[f"{agent}_memory"], binding=ReachCertainty.CONDITIONAL
            )
        return stack

    def test_every_path_is_conditional_and_says_why(self) -> None:
        analysis = run(self.stack())

        assert paths_of(analysis) == {
            direct("billing", "support_memory", "access", "memory.read", "conditional"),
            direct("support", "billing_memory", "access", "memory.read", "conditional"),
        }
        hop = analysis.paths[0].hops[0]
        assert hop.assumptions == (COMPUTED,)
        assert [entry.kind for entry in hop.evidence[0].assumptions] == [
            AssumptionKind.REFERENCE_VALUE,
            AssumptionKind.REFERENCE_VALUE,
        ]

    def test_a_definite_grant_through_a_computed_binding_is_conditional(self) -> None:
        stack = self.stack()
        stack.role("agent", [allow(MEMORY_READ, [pattern(AC, "memory/*")])])

        analysis = run(stack)

        hop = analysis.paths[0].hops[0]
        assert hop.certainty is ReachCertainty.CONDITIONAL
        assert hop.assumptions == (COMPUTED,)
        assert hop.evidence[0].assumptions == ()

    def test_a_recovered_policy_is_an_assumption_of_every_grant_taken_from_it(self) -> None:
        stack = self.stack(recovered=True)
        stack.role(
            "agent", [allow(MEMORY_READ, [pattern(AC, "memory/*")])], assumptions=(RECOVERED,)
        )

        analysis = run(stack)

        evidence = analysis.paths[0].hops[0].evidence[0]
        assert evidence.provenance.value == "recovered_assumed"
        # The assumption is named; the mark the role assembly puts on the statement so
        # that the evaluator answers conditional is no condition of the input
        assert evidence.assumptions == (RECOVERED,)
        assert unscoped_of(analysis) == {("agent", "memory.read", "conditional")}

    def test_a_real_condition_of_an_assumed_statement_is_still_named(self) -> None:
        stack = self.stack(recovered=True)
        condition = {"StringEquals": {"aws:ResourceTag/team": "a"}}
        stack.role(
            "agent",
            [allow(MEMORY_READ, [pattern(AC, "memory/*")], Condition=condition)],
            assumptions=(RECOVERED,),
        )

        analysis = run(stack)

        evidence = analysis.paths[0].hops[0].evidence[0]
        assert [entry.kind for entry in evidence.assumptions] == [
            AssumptionKind.RECOVERED_DOCUMENT,
            AssumptionKind.CONDITION,
        ]
        assert "aws:ResourceTag/team" in evidence.assumptions[1].text
        assert "threatcode:Assumed" not in evidence.assumptions[1].text


class TestGatewayEntry:
    """A gateway anyone can call: its caller holds no credentials, and gets its tools."""

    def stack(self, inbound_auth: str) -> Stack:
        stack = Stack()
        stack.memory("Memory")
        stack.role("GatewayRole", [allow(MEMORY_READ, [pattern(AC, "memory/*")])])
        stack.gateway("Gateway", "GatewayRole", inbound_auth=inbound_auth)
        return stack

    def test_a_gateway_without_inbound_auth_is_an_entry(self) -> None:
        analysis = run(self.stack("none"))

        assert [(entry.address, entry.kind) for entry in analysis.entries] == [
            ("Gateway", EntryKind.GATEWAY)
        ]

    def test_what_its_role_reaches_holds_where_a_tool_makes_the_request(self) -> None:
        """The caller does not hold the role: the role bounds what a tool can do."""
        analysis = run(self.stack("none"))

        assert paths_of(analysis) == {
            direct("Gateway", "Memory", "access", "memory.read", "conditional")
        }
        (hop,) = analysis.paths[0].hops
        (assumption,) = hop.assumptions
        assert (assumption.kind, assumption.subject) == (AssumptionKind.GATEWAY_TOOL, "Gateway")
        assert "through its tools and not with its role" in assumption.text
        assert hop.open_access is None and len(hop.evidence) == 1

    def test_an_agent_with_the_same_role_reaches_the_same_for_certain(self) -> None:
        """The control: an agent holds the credentials of its role, a caller of a gateway none."""
        stack = self.stack("none")
        stack.runtime("Agent", "GatewayRole")

        analysis = run(stack)

        assert direct("Agent", "Memory", "access", "memory.read") in paths_of(analysis)

    def test_a_gateway_whose_inbound_auth_is_not_known_is_a_conditional_entry(self) -> None:
        analysis = run(self.stack("unknown"))

        (path,) = analysis.paths
        assert path.certainty is ReachCertainty.CONDITIONAL
        kinds = {(found.kind, found.subject) for found in path.hops[0].assumptions}
        assert kinds == {
            (AssumptionKind.GATE, "Gateway"),
            (AssumptionKind.GATEWAY_TOOL, "Gateway"),
        }

    def test_a_gateway_with_iam_inbound_auth_is_no_entry(self) -> None:
        analysis = run(self.stack("aws_iam"))

        assert analysis == AccessAnalysis()


class TestWhatAnOpenGatewayForwards:
    """The hop no grant backs: from a gateway without inbound auth to each of its targets."""

    def stack(self, inbound_auth: str = "none", **target: Any) -> Stack:
        stack = Stack()
        stack.role("GatewayRole")
        stack.gateway("Gateway", "GatewayRole", inbound_auth=inbound_auth)
        stack.gateway_target("Tools", "Gateway", **target)
        return stack

    def test_anyone_reaches_each_target_of_the_gateway(self) -> None:
        stack = self.stack()
        stack.gateway_target("MoreTools", "Gateway")
        stack.gateway("Other", "GatewayRole", inbound_auth="custom_jwt")
        stack.gateway_target("NotMine", "Other")

        analysis = run(stack)

        assert paths_of(analysis) == {
            direct("Gateway", "MoreTools", "influence", "gateway.invoke"),
            direct("Gateway", "Tools", "influence", "gateway.invoke"),
        }

    def test_the_hop_rests_on_the_open_access_and_cites_no_grant(self) -> None:
        analysis = run(self.stack())

        (hop,) = analysis.paths[0].hops
        assert hop.evidence == () and hop.assumptions == ()
        assert hop.certainty is ReachCertainty.DEFINITE
        opened = hop.open_access
        assert opened is not None
        assert (opened.resource, opened.fact, opened.value) == ("Gateway", "inbound_auth", "none")
        assert "no credentials are needed" in opened.text
        assert hop.to_dict()["open_access"] == opened.to_dict()

    def test_it_is_listed_in_the_blast_radius_without_a_role(self) -> None:
        analysis = run(self.stack())

        (radius,) = analysis.blast_radius
        (row,) = radius.reach
        assert (row.capability, row.target, row.role, row.hops) == (
            "gateway.invoke",
            "Tools",
            "",
            1,
        )
        assert row.certainty is ReachCertainty.DEFINITE and row.threat_id

    def test_a_target_that_only_reads_the_gateway_is_reached_conditionally(self) -> None:
        """A plan records that the value reads the gateway, not that it is the gateway."""
        analysis = run(self.stack(computed=True))

        (path,) = analysis.paths
        assert path.certainty is ReachCertainty.CONDITIONAL
        (assumption,) = path.hops[0].assumptions
        assert assumption.kind is AssumptionKind.COMPUTED_READ

    def test_a_gateway_whose_auth_is_not_known_forwards_conditionally(self) -> None:
        analysis = run(self.stack("unknown"))

        (path,) = analysis.paths
        assert path.certainty is ReachCertainty.CONDITIONAL
        (assumption,) = path.hops[0].assumptions
        assert (assumption.kind, assumption.subject) == (AssumptionKind.GATE, "Gateway")

    def test_a_target_under_a_condition_is_reached_conditionally(self) -> None:
        analysis = run(self.stack(condition="IsProd"))

        (path,) = analysis.paths
        (assumption,) = path.hops[0].assumptions
        assert assumption.kind is AssumptionKind.CONDITIONAL_REFERENCE
        assert "Tools is created only when the condition IsProd" in assumption.text

    def test_a_gateway_with_inbound_auth_forwards_nothing_to_anyone(self) -> None:
        assert run(self.stack("custom_jwt")) == AccessAnalysis()
        assert run(self.stack("authenticate_only")) == AccessAnalysis()

    def test_a_catalog_without_the_capability_reports_no_such_hop(self) -> None:
        analysis = run(self.stack(), catalog_of("memory.read"))

        assert analysis.paths == ()


class TestAssumeRole:
    def stack(self, trust: dict[str, object], *, grant: bool) -> Stack:
        stack = Stack()
        stack.secret("Vault")
        stack.role("AgentRole")
        stack.runtime("Agent", "AgentRole")
        stack.role(
            "AdminRole",
            [allow("secretsmanager:GetSecretValue", [stack.arn("Vault")])],
            trust=[trust],
        )
        if grant:
            stack.role("AgentRole", [allow("sts:AssumeRole", [stack.arn("AdminRole")])])
        return stack

    def path(self, certainty: str = "definite") -> object:
        return expected(
            "Agent",
            "Vault",
            ("Agent", "AdminRole", "assume", "sts.assume"),
            ("AdminRole", "Vault", "access", "secrets.read"),
            certainty=certainty,
        )

    def root(self) -> PolicyValue:
        return PolicyValue.of("arn:", PARTITION, ":iam::", ACCOUNT, ":root")

    def test_a_role_that_trusts_the_account_is_gained_with_a_grant(self) -> None:
        # The trust policy and the grant allow what the reference lists beside AssumeRole
        trust = trusting({"AWS": [self.root()]}, Action=[ASSUME, *further(ASSUME)])
        stack = self.stack(trust, grant=False)
        stack.role("AgentRole", [allow([ASSUME, *further(ASSUME)], [stack.arn("AdminRole")])])
        analysis = run(stack)

        assert paths_of(analysis) == {self.path()}
        assert analysis.blast_radius[0].roles == ("AgentRole", "AdminRole")

    def test_a_role_that_trusts_the_account_is_not_gained_without_a_grant(self) -> None:
        analysis = run(self.stack(trusting({"AWS": [self.root()]}), grant=False))

        assert paths_of(analysis) == set()

    def test_a_role_that_names_the_agents_role_is_gained_without_a_grant(self) -> None:
        base = self.stack(trusting({"Service": "ec2.amazonaws.com"}), grant=False)
        trust = trusting({"AWS": [base.arn("AgentRole")]}, Action=[ASSUME, *further(ASSUME)])
        analysis = run(self.stack(trust, grant=False))

        assert paths_of(analysis) == {self.path()}
        evidence, *beside = analysis.paths[0].hops[0].evidence
        assert [entry.action for entry in beside] == further(ASSUME)
        assert (evidence.role, evidence.policy, evidence.resource) == (
            "AdminRole",
            "AdminRole#AssumeRolePolicyDocument",
            "",
        )

    def test_a_grant_alone_does_not_open_a_role_that_trusts_only_a_service(self) -> None:
        analysis = run(self.stack(trusting({"Service": "ec2.amazonaws.com"}), grant=True))

        assert paths_of(analysis) == set()
        assert reach_of(analysis, "Agent") == set()


class TestOwnAndOthers:
    def stack(self) -> Stack:
        stack = Stack()
        stack.memory("OwnMemory")
        stack.memory("OtherMemory")
        stack.role("Role", [allow(TAMPER, "*")])
        stack.runtime("Agent", "Role", refers_to=["OwnMemory"])
        stack.runtime("OtherAgent")
        return stack

    def test_a_capability_about_others_and_one_about_the_agent_itself_do_not_mix(self) -> None:
        analysis = run(self.stack())

        assert paths_of(analysis) == {
            direct("Agent", "OtherAgent", "influence", "control.tamper"),
            direct("Agent", "OtherMemory", "influence", "control.tamper"),
        }
        assert reach_of(analysis, "Agent") == {
            ("control.tamper", "OtherAgent", "definite"),
            ("control.tamper", "OtherMemory", "definite"),
            ("control.self_modify", "Agent", "definite"),
            ("control.self_modify", "OwnMemory", "definite"),
        }

    def test_an_entry_without_a_role_is_listed_and_says_why(self) -> None:
        analysis = run(self.stack())

        assert gaps_of(analysis) == {("OtherAgent", "role_reference_unknown")}
        radius = analysis.blast_radius[1]
        assert (radius.agent, radius.roles, radius.reach) == ("OtherAgent", (), ())
        assert [gap.address for gap in radius.not_evaluable] == ["OtherAgent"]

    def test_an_entry_whose_role_the_input_does_not_create_says_how_it_is_named(self) -> None:
        stack = self.stack()
        stack.unresolved_role("OtherAgent")

        analysis = run(stack)

        (gap,) = analysis.not_evaluable
        assert (gap.address, gap.reason) == ("OtherAgent", NotEvaluableReason.ROLE_NOT_IN_INPUT)
        assert gap.detail == "the role is named by RoleArn as <param:RoleArn>"


class TestTheScopeOfSeveralGrants:
    """Pulling an image needs two actions on the repository; each may be granted its own way."""

    PULL = ("ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer")

    def stack(self, *statements: dict[str, object]) -> Stack:
        stack = Stack()
        stack.repository("Repo")
        stack.role("Role", [*statements, allow("ecr:GetAuthorizationToken", "*")])
        stack.runtime("Agent", "Role")
        return stack

    def test_a_capability_reaches_only_what_every_one_of_its_actions_reaches(self) -> None:
        base = self.stack()
        stack = self.stack(
            allow(self.PULL[0], [pattern("ecr", "repository/*")]),
            allow(self.PULL[1], [base.arn("Repo")]),
        )

        analysis = run(stack)

        # One action is on a wildcard, but the image can be pulled from this repository
        # only: someone gave this agent this repository, which is inventory
        assert reach_of(analysis, "Agent") == {("image.pull", "Repo", "definite")}
        assert paths_of(analysis) == set()
        assert unscoped_of(analysis) == set()

    def test_every_action_on_a_wildcard_is_a_finding(self) -> None:
        stack = self.stack(allow(self.PULL, [pattern("ecr", "repository/*")]))

        analysis = run(stack)

        assert paths_of(analysis) == {direct("Agent", "Repo", "access", "image.pull")}
        assert unscoped_of(analysis) == {("Role", "image.pull", "definite")}

    def test_of_two_statements_for_one_action_the_wider_one_is_cited(self) -> None:
        base = self.stack()
        stack = self.stack(
            allow(self.PULL, [base.arn("Repo")]),
            allow(self.PULL, [pattern("ecr", "repository/*")]),
        )

        analysis = run(stack)

        assert paths_of(analysis) == {direct("Agent", "Repo", "access", "image.pull")}
        cited = [entry.statement_index for entry in analysis.paths[0].hops[0].evidence]
        assert cited == [1, 1, 2]

    def test_a_surer_statement_is_cited_before_a_wider_one(self) -> None:
        base = self.stack()
        condition = {"StringEquals": {"aws:ResourceTag/team": "a"}}
        stack = self.stack(
            allow(self.PULL, [base.arn("Repo")]),
            allow(self.PULL, [pattern("ecr", "repository/*")], Condition=condition),
        )

        analysis = run(stack)

        # The reach is definite through the grant written for this repository, which
        # is inventory; the wildcard under a condition is the role-level finding
        assert reach_of(analysis, "Agent") == {("image.pull", "Repo", "definite")}
        assert paths_of(analysis) == set()
        assert unscoped_of(analysis) == {("Role", "image.pull", "conditional")}


class TestWhatAGainedRoleAdds:
    def stack(self, *, direct_condition: bool = False, direct_grant: bool = True) -> Stack:
        stack = Stack()
        stack.secret("Secret")
        read = allow("secretsmanager:GetSecretValue", [stack.arn("Secret")])
        stack.role("ToolRole", [read])
        stack.interpreter("Tool", "ToolRole")
        statements = [allow(SESSION, [stack.arn("Tool")])]
        if direct_grant:
            own = dict(read)
            if direct_condition:
                own["Condition"] = {"StringEquals": {"aws:ResourceTag/team": "a"}}
            statements.append(own)
        stack.role("AgentRole", statements)
        stack.runtime("Agent", "AgentRole")
        return stack

    def test_a_gained_role_that_reaches_what_the_agent_reaches_anyway_raises_nothing(
        self,
    ) -> None:
        analysis = run(self.stack())
        (radius,) = analysis.blast_radius

        assert paths_of(analysis) == set()
        secret = [
            (row.role, row.hops, row.threat_id) for row in radius.reach if row.target == "Secret"
        ]
        assert secret == [("AgentRole", 1, ""), ("ToolRole", 2, "")]

    def test_a_gained_role_that_reaches_it_more_surely_is_a_finding(self) -> None:
        analysis = run(self.stack(direct_condition=True))

        assert paths_of(analysis) == {
            expected(
                "Agent",
                "Secret",
                ("Agent", "Tool", "assume", "interpreter.invoke"),
                ("Tool", "Secret", "access", "secrets.read"),
            )
        }
        (radius,) = analysis.blast_radius
        rows = {
            (row.role, row.certainty.value, bool(row.threat_id))
            for row in radius.reach
            if row.target == "Secret"
        }
        assert rows == {("AgentRole", "conditional", False), ("ToolRole", "definite", True)}

    def test_a_gained_role_that_reaches_what_the_agent_cannot_is_a_finding(self) -> None:
        analysis = run(self.stack(direct_grant=False))

        assert len(analysis.paths) == 1 and len(analysis.paths[0].hops) == 2


class TestEqualWays:
    """Two ways to one end that are equally sure and equally long (review finding F9).

    One of them is reported: the first by the order of the paths. Neither is held
    against the other, so the path is never lost to the tie, and which one is reported
    does not depend on the order in which the input states its resources.
    """

    def stack(self, tools: tuple[str, ...] = ("ToolA", "ToolB"), *, also: bool = False) -> Stack:
        stack = Stack()
        stack.secret("Secret")
        for tool in tools:
            stack.role(
                f"{tool}Role", [allow("secretsmanager:GetSecretValue", [stack.arn("Secret")])]
            )
            stack.interpreter(tool, f"{tool}Role")
        statements = [allow(SESSION, [pattern(AC, "code-interpreter-custom/*")])]
        if also:
            statements.append(
                allow(
                    "secretsmanager:GetSecretValue",
                    [stack.arn("Secret")],
                    Condition={"StringEquals": {"aws:ResourceTag/team": "a"}},
                )
            )
        stack.role("AgentRole", statements)
        stack.runtime("Agent", "AgentRole")
        return stack

    def through(self, tool: str) -> object:
        return expected(
            "Agent",
            "Secret",
            ("Agent", tool, "assume", "interpreter.invoke"),
            (tool, "Secret", "access", "secrets.read"),
        )

    def test_two_equal_interpreters_to_one_secret_are_one_path(self) -> None:
        analysis = run(self.stack())

        assert paths_of(analysis) == {self.through("ToolA")}

    def test_the_first_by_the_order_of_the_paths_is_reported_wherever_it_is_stated(self) -> None:
        for tools in (("ToolA", "ToolB"), ("ToolB", "ToolA")):
            stack = self.stack(tools)
            for order in (None, sorted(stack._resources), sorted(stack._resources, reverse=True)):
                analysis = access.analyze(
                    stack.graph(order), stack.roles(), CATALOG, arns=stack.arns()
                )

                assert paths_of(analysis) == {self.through("ToolA")}, (tools, order)

    def test_three_equal_ways_are_still_one_path(self) -> None:
        analysis = run(self.stack(("ToolC", "ToolA", "ToolB")))

        assert paths_of(analysis) == {self.through("ToolA")}

    def test_both_ways_are_listed_in_the_blast_radius_and_one_carries_the_threat(self) -> None:
        analysis = run(self.stack())
        (radius,) = analysis.blast_radius

        rows = {
            (row.role, row.hops, bool(row.threat_id))
            for row in radius.reach
            if row.target == "Secret"
        }
        assert rows == {("ToolARole", 2, True), ("ToolBRole", 2, False)}

    def test_equal_ways_that_add_to_a_less_sure_direct_reach_are_one_path_too(self) -> None:
        # The agent reads the secret itself under a condition; each tool reads it for certain
        analysis = run(self.stack(also=True))

        assert paths_of(analysis) == {self.through("ToolA")}

    def test_a_resource_with_two_roles_is_one_path_through_the_first_role(self) -> None:
        stack = self.stack(("Tool",))
        # The input does not settle which of two roles the tool runs as
        stack.role("OtherRole", [allow("secretsmanager:GetSecretValue", [stack.arn("Secret")])])
        stack._bindings.append(_Binding("Tool", "OtherRole"))

        analysis = run(stack)

        (path,) = analysis.paths
        assert [hop.destination for hop in path.hops] == ["Tool", "Secret"]
        assert {entry.role for entry in path.hops[-1].evidence} == {"OtherRole"}
        (radius,) = analysis.blast_radius
        assert {
            (row.role, bool(row.threat_id)) for row in radius.reach if row.target == "Secret"
        } == {("OtherRole", True), ("ToolRole", False)}


class TestWhatACapabilityNeedsElsewhere:
    def stack(self, token: dict[str, object]) -> Stack:
        stack = Stack()
        stack.repository("Repo")
        pull = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        stack.role("Role", [allow(pull, [pattern("ecr", "repository/*")]), token])
        stack.runtime("Agent", "Role")
        return stack

    def test_it_is_part_of_how_sure_the_hop_is(self) -> None:
        condition = {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}
        analysis = run(self.stack(allow("ecr:GetAuthorizationToken", "*", Condition=condition)))

        assert paths_of(analysis) == {
            direct("Agent", "Repo", "access", "image.pull", "conditional")
        }
        token = analysis.paths[0].hops[0].evidence[-1]
        assert (token.action, token.resource) == ("ecr:GetAuthorizationToken", "*")
        assert [entry.kind for entry in token.assumptions] == [AssumptionKind.CONDITION]
        assert unscoped_of(analysis) == {("Role", "image.pull", "conditional")}

    def test_it_is_no_part_of_how_wide_the_grant_is(self) -> None:
        base = self.stack(allow("ecr:GetAuthorizationToken", "*"))
        stack = Stack()
        stack.repository("Repo")
        pull = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        stack.role(
            "Role", [allow(pull, [base.arn("Repo")]), allow("ecr:GetAuthorizationToken", "*")]
        )
        stack.runtime("Agent", "Role")

        analysis = run(stack)

        # The token action on * does not make the grant on this repository a wide one
        assert reach_of(analysis, "Agent") == {("image.pull", "Repo", "definite")}
        assert paths_of(analysis) == set()

    def test_a_token_action_granted_on_the_repository_only_is_not_granted(self) -> None:
        analysis = run(
            self.stack(allow("ecr:GetAuthorizationToken", [pattern("ecr", "repository/*")]))
        )

        assert reach_of(analysis, "Agent") == set()


class TestAnArnTheInputStatesAsText:
    """A plan that updates a resource that exists knows its ARN."""

    TEXT = "arn:aws:secretsmanager:us-east-1:123456789012:secret:orders-AbCdEf"

    def stack(self) -> Stack:
        stack = Stack()
        stack.secret("Orders")
        stack.stated_arn("Orders", self.TEXT)
        stack.role("Role", [allow("secretsmanager:GetSecretValue", [self.TEXT])])
        stack.runtime("Agent", "Role")
        return stack

    def test_a_literal_arn_that_is_the_arn_of_a_node_reaches_that_node(self) -> None:
        analysis = run(self.stack())

        # The node, once: the same text is not also something the input does not create
        assert reach_of(analysis, "Agent") == {("secrets.read", "Orders", "definite")}
        # A grant on exactly that node, as one by reference is: inventory (finding F7)
        assert paths_of(analysis) == set()
        assert unscoped_of(analysis) == set()

    def test_the_same_grant_on_a_shared_role_is_a_finding_for_both_agents(self) -> None:
        stack = self.stack()
        stack.runtime("Other", "Role")

        analysis = run(stack)

        assert paths_of(analysis) == {
            direct("Agent", "Orders", "access", "secrets.read"),
            direct("Other", "Orders", "access", "secrets.read"),
        }

    def test_the_same_grant_by_reference_says_the_same(self) -> None:
        by_text = self.stack()
        by_reference = Stack()
        by_reference.secret("Orders")
        by_reference.role(
            "Role", [allow("secretsmanager:GetSecretValue", [by_reference.arn("Orders")])]
        )
        by_reference.runtime("Agent", "Role")

        one, other = run(by_text), run(by_reference)

        assert paths_of(one) == paths_of(other) == set()
        assert reach_of(one, "Agent") == reach_of(other, "Agent")
        assert unscoped_of(one) == unscoped_of(other) == set()

    def test_a_literal_arn_of_another_resource_is_still_an_external_target(self) -> None:
        stack = self.stack()
        other = self.TEXT.replace("orders", "payments")
        stack.role("Role", [allow("secretsmanager:GetSecretValue", [self.TEXT, other])])

        analysis = run(stack)

        assert reach_of(analysis, "Agent") == {
            ("secrets.read", "Orders", "definite"),
            ("secrets.read", f"external:aws_secretsmanager_secret:{other}", "conditional"),
        }


POLICY_CATALOG = Catalog(
    [
        Cap(
            "policy.update",
            HopKind.INFLUENCE,
            Severity.HIGH,
            ("policy",),
            all_of=actions("UpdatePolicy"),
        ),
        Cap(
            "policy.replace",
            HopKind.INFLUENCE,
            Severity.HIGH,
            ("policy",),
            all_of=actions("DeletePolicy", "CreatePolicy"),
        ),
    ]
)
UPDATE = actions("UpdatePolicy")


class TestWhatLiesUnderAnotherNode:
    """A policy lies under its policy engine: its ARN starts with the ARN of the engine."""

    def stack(self, *statements: dict[str, object]) -> Stack:
        stack = Stack()
        stack.engine("EngineA")
        stack.engine("EngineB")
        stack.policy("PolicyA1", "EngineA")
        stack.policy("PolicyA2", "EngineA")
        stack.policy("PolicyB1", "EngineB")
        stack.role("Role", list(statements))
        stack.runtime("Agent", "Role")
        return stack

    def reached(self, stack: Stack) -> set[tuple[str, str, str]]:
        return reach_of(run(stack, POLICY_CATALOG), "Agent")

    def test_the_arn_of_a_policy_names_its_engine(self) -> None:
        assert str(self.stack().arn("PolicyA1")).endswith(
            ":policy-engine/<node:EngineA#id>/policy/<node:PolicyA1#id>"
        )

    def test_a_grant_on_what_lies_under_an_engine_reaches_its_policies_only(self) -> None:
        base = self.stack()
        stack = self.stack(allow(UPDATE, [under(base.arn("EngineA"), "/policy/*")]))

        analysis = run(stack, POLICY_CATALOG)

        # Every policy of the engine, not one policy by name: a path for each
        assert paths_of(analysis) == {
            direct("Agent", "PolicyA1", "influence", "policy.update"),
            direct("Agent", "PolicyA2", "influence", "policy.update"),
        }
        # The grant is confined to one named engine, so there is no role-level finding
        assert unscoped_of(analysis) == set()

    def test_a_grant_on_one_policy_reaches_that_policy_only(self) -> None:
        base = self.stack()
        stack = self.stack(allow(UPDATE, [base.arn("PolicyA1")]))

        analysis = run(stack, POLICY_CATALOG)

        assert self.reached(stack) == {("policy.update", "PolicyA1", "definite")}
        # It names the policy by two references, which no classification covers; the
        # reach is what the evaluator proves, and it is inventory
        assert paths_of(analysis) == set()

    def test_a_grant_on_the_engine_itself_reaches_no_policy(self) -> None:
        base = self.stack()

        assert self.reached(self.stack(allow(UPDATE, [base.arn("EngineA")]))) == set()

    def test_a_deny_under_one_engine_leaves_the_policies_of_the_other_definite(self) -> None:
        base = self.stack()
        stack = self.stack(
            allow(UPDATE, [pattern(AC, "policy-engine/*")]),
            deny(UPDATE, [under(base.arn("EngineA"), "/policy/*")]),
        )

        assert self.reached(stack) == {("policy.update", "PolicyB1", "definite")}

    def test_actions_scoped_in_two_ways_meet_on_the_policy_they_both_reach(self) -> None:
        base = self.stack()
        delete, create = actions("DeletePolicy", "CreatePolicy")
        stack = self.stack(
            allow(delete, [under(base.arn("EngineA"), "/policy/*")]),
            allow(create, [base.arn("PolicyA2"), base.arn("PolicyB1")]),
        )

        assert self.reached(stack) == {("policy.replace", "PolicyA2", "definite")}


class TestExternalTargets:
    def test_a_literal_arn_that_is_no_node_is_one_external_target(self) -> None:
        stack = Stack()
        stack.secret("OwnSecret")
        outside = pattern("secretsmanager", "secret:partner-AbCdEf")
        stack.role("Role", [allow("secretsmanager:GetSecretValue", [outside])])
        stack.runtime("Agent", "Role")

        analysis = run(stack)

        # One resource named by text is a named resource: someone gave this agent this
        # secret. It is listed, and it is no finding about the agent or about the role
        target = f"external:aws_secretsmanager_secret:{outside}"
        assert ("secrets.read", target, "definite") in reach_of(analysis, "Agent")
        assert paths_of(analysis) == set()
        assert unscoped_of(analysis) == set()

        # On a role two agents run as it is a path for each, as a grant on a node is
        stack.runtime("Second", "Role")
        shared = run(stack)
        assert paths_of(shared) == {
            direct(agent, target, "access", "secrets.read") for agent in ("Agent", "Second")
        }
        assert unscoped_of(shared) == set()

    def test_a_resource_that_may_be_in_another_account_is_reached_at_most_conditionally(
        self,
    ) -> None:
        stack = Stack()
        stack.secret("OwnSecret")
        outside = f"arn:aws:secretsmanager:{LITERAL_REGION}:999999999999:secret:partner-AbCdEf"
        stack.role("Role", [allow("secretsmanager:GetSecretValue", [outside])])
        stack.runtime("Agent", "Role")
        stack.runtime("Second", "Role")

        analysis = run(stack)

        # The evaluator takes the role and the resource to be in one account; a resource
        # of another account is reached only if its own policy allows it as well
        target = f"external:aws_secretsmanager_secret:{outside}"
        assert paths_of(analysis) == {
            direct(agent, target, "access", "secrets.read", "conditional")
            for agent in ("Agent", "Second")
        }
        # The evaluator is told the account the ARN names, and says so of the grant
        hop = analysis.paths[0].hops[0]
        assert hop.assumptions == ()
        (assumption,) = hop.evidence[0].assumptions
        assert (assumption.kind, assumption.subject) == (AssumptionKind.LIMITED_BY, outside)
        assert "another account" in assumption.text

    def test_a_bucket_named_by_text_may_be_in_any_account(self) -> None:
        stack = Stack()
        stack.role("Role", [allow("s3:GetObject", ["arn:aws:s3:::partner-data"])])
        stack.runtime("Agent", "Role")
        stack.runtime("Second", "Role")

        analysis = run(stack)

        assert [path.certainty for path in analysis.paths] == [ReachCertainty.CONDITIONAL] * 2

    def test_a_scope_that_is_a_parameter_is_one_target_of_unknown_certainty(self) -> None:
        from threatcode.iam.roles import parameter_segment

        stack = Stack()
        stack.secret("OwnSecret")
        scope = PolicyValue((parameter_segment("SecretArn"),))
        stack.role("Role", [allow("secretsmanager:GetSecretValue", [scope])])
        stack.runtime("Agent", "Role")

        analysis = run(stack)

        assert paths_of(analysis) == set()
        assert unscoped_of(analysis) == set()
        assert reach_of(analysis, "Agent") == {
            ("secrets.read", "external:aws_secretsmanager_secret:<param:SecretArn>", "unknown")
        }

    def test_a_capability_of_several_kinds_names_them_all_for_what_it_cannot_tell(self) -> None:
        stack = Stack()
        outside = literal(AC, "runtime/partner-agent")
        stack.role("Role", [allow(EXEC, [outside, f"{outside}{ENDPOINT}"])])
        stack.runtime("Agent", "Role")

        analysis = run(stack)

        # The ARN of a runtime is a runtime: one target of that kind
        targets = {target for _, target, _ in reach_of(analysis, "Agent")}
        assert f"external:runtime:{outside}" in targets
        assert not {target for target in targets if target.startswith("external:runtime/")}

        # A scope whose text is not known may be either kind: it is named by both
        from threatcode.iam.roles import parameter_segment

        scope = PolicyValue((parameter_segment("AgentArn"),))
        stack.role("Role", [allow(EXEC, [scope])])
        unknown = reach_of(run(stack), "Agent")
        assert ("runtime.exec", "external:runtime/harness:<param:AgentArn>", "unknown") in unknown

"""Reports with AgentCore content, built by hand from the output model.

The access analysis is built by another stream, so the tests of the formatters and of
the CLI construct what it will produce from the types in ``threatcode.models``, the way
``threatcode.agentcore.access.threats`` says each class of finding is shaped:

- a path finding carries ``Threat.agent_path``, has the entry as its resource, the rule id
  and threat id of the recipes, and the severity and confidence of its certainty;
- a role-level finding (an unscoped grant) carries its grants and agents in
  ``Threat.metadata``;
- a role that is not evaluable is one finding of severity info, with its gaps in the
  metadata.

``agent_report`` holds one of each, two agents, a blast radius that a cap cut short and
both classes of "not evaluable".
"""

from __future__ import annotations

from typing import Any

from threatcode.agentcore import access
from threatcode.ir.edges import EdgeType, InfraEdge
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone
from threatcode.models.report import (
    AgentBlastRadius,
    AggregatedReach,
    EntryKind,
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    Reach,
    ThreatReport,
)
from threatcode.models.threat import (
    NO_TARGET,
    AgentHop,
    AgentPath,
    AssumptionKind,
    GrantEvidence,
    HopKind,
    OpenAccess,
    PathAssumption,
    PathClass,
    PolicyProvenance,
    ReachCertainty,
    Severity,
    Threat,
    ThreatSource,
    path_confidence,
    path_rule_id,
    path_severity,
    path_threat_id,
)

DEFINITE = ReachCertainty.DEFINITE
CONDITIONAL = ReachCertainty.CONDITIONAL
UNKNOWN = ReachCertainty.UNKNOWN

RUNTIME_TYPE = "AWS::BedrockAgentCore::Runtime"
ROLE_TYPE = "AWS::IAM::Role"

TIMESTAMP = "2026-01-01T00:00:00+00:00"
VERSION = "0.0.0-test"

# What the capability catalog copies into the metadata of a threat
CATALOG_METADATA: dict[str, Any] = {
    "owasp": {"agentic_top_10": ["ASI03"]},
    "provenance": "docs-derived",
}

CONDITION = PathAssumption(
    AssumptionKind.CONDITION,
    "InterpreterRole#Policies.0.PolicyDocument[0]",
    "The statement has a Condition block, which is not evaluated.",
)


def evidence(**overrides: Any) -> GrantEvidence:
    values: dict[str, Any] = {
        "role": "SharedRole",
        "policy": "SharedRole#Policies.0.PolicyDocument",
        "provenance": PolicyProvenance.RENDERED,
        "statement_index": 1,
        "action": "bedrock-agentcore:GetMemory",
        "resource": "arn:aws:bedrock-agentcore:*:*:memory/*",
        "sid": "Memory",
    }
    values.update(overrides)
    return GrantEvidence(**values)


def hop(source: str, destination: str, **overrides: Any) -> AgentHop:
    values: dict[str, Any] = {
        "source": source,
        "destination": destination,
        "kind": HopKind.INFLUENCE,
        "capability": "memory.read",
        "certainty": DEFINITE,
        "evidence": (evidence(),),
    }
    values.update(overrides)
    return AgentHop(**values)


def direct_path(
    entry: str = "RuntimeA", target: str = "MemoryB", capability: str = "memory.read"
) -> AgentPath:
    """One hop with the entry's own role: a definite read of another agent's memory."""
    return AgentPath(entry, target, capability, (hop(entry, target, capability=capability),))


def escalation_path(entry: str = "RuntimeA") -> AgentPath:
    """A runtime gains the role of a code interpreter and reads a secret with it.

    The second hop rests on a statement with a Condition, so the path is conditional.
    """
    first = hop(
        entry,
        "Interpreter",
        kind=HopKind.ASSUME,
        capability="interpreter.invoke",
        evidence=(
            evidence(action="bedrock-agentcore:StartCodeInterpreterSession", resource="*"),
            evidence(action="bedrock-agentcore:InvokeCodeInterpreter", resource="*"),
        ),
    )
    second = hop(
        "Interpreter",
        "Secret",
        capability="secrets.read",
        certainty=CONDITIONAL,
        evidence=(
            evidence(
                role="InterpreterRole",
                policy="InterpreterRole#Policies.0.PolicyDocument",
                statement_index=0,
                sid=None,
                action="secretsmanager:GetSecretValue",
                resource="<node:Secret#arn>",
                assumptions=(CONDITION,),
            ),
        ),
    )
    return AgentPath(entry, "Secret", "secrets.read", (first, second))


def path_threat(
    path: AgentPath,
    base: Severity = Severity.HIGH,
    *,
    title: str = "Agent can read another agent's memory",
    **overrides: Any,
) -> Threat:
    """The threat of a path finding, as ``access.threats`` shapes it.

    A capability that is no capability id (hostile text) has no rule id of the recipe;
    pass ``rule_id`` for it.
    """
    rule_id = overrides.pop("rule_id", None) or path_rule_id(PathClass.PATH, path.capability)
    values: dict[str, Any] = {
        "id": path_threat_id(rule_id, path.entry, path.target, path.capability),
        "title": title,
        "description": (
            f"If {path.entry} is prompt-injected it can use {path.capability} on {path.target}."
        ),
        "stride_category": "information_disclosure",
        "severity": path_severity(base, path.certainty),
        "source": ThreatSource.AGENT_PATH,
        "resource_type": RUNTIME_TYPE,
        "resource_address": path.entry,
        "mitigation": "Scope the grant to the resources of this agent.",
        "rule_id": rule_id,
        "confidence": path_confidence(path.certainty),
        "metadata": {
            access.METADATA_CLASS: PathClass.PATH.value,
            access.METADATA_CAPABILITY: path.capability,
            access.METADATA_CERTAINTY: path.certainty.value,
            # As the producer writes it: 1.0.0's fingerprint reads it in place of the address
            "fingerprint_hint": f"{path.entry} -> {path.target}",
            **CATALOG_METADATA,
        },
        "mitre_techniques": ["T1530"],
        "mitre_tactics": ["collection"],
        "agent_path": path,
    }
    values.update(overrides)
    return Threat(**values)


def unscoped_threat(role: str = "SharedRole", capability: str = "memory.read") -> Threat:
    """The role-level finding for a grant that is not scoped to named resources."""
    grant = access.UnscopedGrant(
        role=role,
        capability=capability,
        certainty=DEFINITE,
        evidence=(evidence(role=role),),
        agents=("RuntimeA", "RuntimeB"),
    )
    rule_id = path_rule_id(PathClass.UNSCOPED_GRANT, capability)
    return Threat(
        id=path_threat_id(rule_id, role, NO_TARGET, capability),
        title="Agent role can read every memory",
        description=f"{role} allows {capability} on resources it does not name.",
        stride_category="information_disclosure",
        severity=Severity.HIGH,
        source=ThreatSource.AGENT_PATH,
        resource_type=ROLE_TYPE,
        resource_address=role,
        mitigation="Name the memory resources the role needs.",
        rule_id=rule_id,
        confidence=path_confidence(DEFINITE),
        metadata={**grant.to_metadata(), **CATALOG_METADATA},
        mitre_techniques=["T1530"],
        mitre_tactics=["collection"],
    )


ROLE_GAP = NotEvaluable(
    "InterpreterRole",
    NotEvaluableKind.ROLE,
    NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED,
    "arn:aws:iam::aws:policy/SomeNewPolicy is not vendored",
)
RESOURCE_GAP = NotEvaluable(
    "Queue",
    NotEvaluableKind.RESOURCE,
    NotEvaluableReason.PROPERTIES_UNREADABLE,
    "Properties is not a mapping",
)


def role_not_evaluable_threat(gap: NotEvaluable = ROLE_GAP) -> Threat:
    """The info finding for a role that was not evaluated in full."""
    rule_id = path_rule_id(PathClass.ROLE_NOT_EVALUABLE)
    return Threat(
        id=path_threat_id(rule_id, gap.address, NO_TARGET, ""),
        title="Agent role could not be evaluated in full",
        description=f"What {gap.address} can reach is not known in full: {gap.detail}.",
        stride_category="information_disclosure",
        severity=Severity.INFO,
        source=ThreatSource.AGENT_PATH,
        resource_type=ROLE_TYPE,
        resource_address=gap.address,
        mitigation="Scan an input that holds the policy.",
        rule_id=rule_id,
        confidence=1.0,
        metadata={
            access.METADATA_CLASS: PathClass.ROLE_NOT_EVALUABLE.value,
            access.METADATA_REASONS: [gap.to_dict()],
        },
    )


def blast_radius(report: ThreatReport) -> list[AgentBlastRadius]:
    """Two agents: one whose listing a cap cut short, one with inventory only."""
    by_target = {
        (t.agent_path.entry, t.agent_path.target): t.id
        for t in report.threats
        if t.agent_path is not None
    }
    runtime_a = AgentBlastRadius(
        agent="RuntimeA",
        kind=EntryKind.RUNTIME,
        roles=("SharedRole", "InterpreterRole"),
        reach=(
            Reach("memory.read", "MemoryA", DEFINITE, "SharedRole", own=True),
            Reach(
                "memory.read",
                "MemoryB",
                DEFINITE,
                "SharedRole",
                threat_id=by_target.get(("RuntimeA", "MemoryB"), ""),
            ),
            Reach(
                "secrets.read",
                "Secret",
                CONDITIONAL,
                "InterpreterRole",
                hops=2,
                threat_id=by_target.get(("RuntimeA", "Secret"), ""),
            ),
            Reach(
                "secrets.read", "external:secret:arn:aws:secretsmanager:*", UNKNOWN, "SharedRole"
            ),
        ),
        aggregated=(AggregatedReach("SharedRole", "image.pull", 37, DEFINITE),),
        truncated=True,
        not_evaluable=(ROLE_GAP,),
    )
    runtime_b = AgentBlastRadius(
        agent="RuntimeB",
        kind=EntryKind.RUNTIME,
        roles=("SharedRole",),
        reach=(Reach("memory.read", "MemoryB", DEFINITE, "SharedRole", own=True),),
    )
    return [runtime_a, runtime_b]


def agent_report(*, resource_gap: bool = False) -> ThreatReport:
    """A report with every class of finding of the access analysis.

    One definite path, one conditional path of two hops, one role-level finding, one
    role that is not evaluable, two agents of which one has a truncated blast radius.
    ``resource_gap`` adds a resource whose properties could not be read, the kind of
    gap that leaves a scan incomplete.
    """
    report = ThreatReport(
        scanned_resources=9, input_file="stack.json", timestamp=TIMESTAMP, version=VERSION
    )
    report.add(path_threat(direct_path()))
    report.add(
        path_threat(
            escalation_path(),
            Severity.CRITICAL,
            title="Agent can read a secret through a code interpreter",
        )
    )
    report.add(unscoped_threat())
    report.add(role_not_evaluable_threat())
    report.agent_blast_radius = blast_radius(report)
    report.not_evaluable = [ROLE_GAP]
    if resource_gap:
        report.not_evaluable = [ROLE_GAP, RESOURCE_GAP]
    return report


OPEN_GATEWAY = OpenAccess(
    resource="ToolsGateway",
    fact="inbound_auth",
    value="none",
    text=(
        "ToolsGateway has no inbound auth: it forwards the request of anyone to its "
        "targets, and no credentials are needed."
    ),
)


def open_gateway_report() -> ThreatReport:
    """A gateway anyone can call, and the one hop to its target that no grant backs."""
    forwarded = AgentHop(
        source="ToolsGateway",
        destination="PartnerTools",
        kind=HopKind.INFLUENCE,
        capability="gateway.invoke",
        certainty=DEFINITE,
        evidence=(),
        open_access=OPEN_GATEWAY,
    )
    path = AgentPath("ToolsGateway", "PartnerTools", "gateway.invoke", (forwarded,))
    report = ThreatReport(
        scanned_resources=3, input_file="gateway.json", timestamp=TIMESTAMP, version=VERSION
    )
    threat = path_threat(path, Severity.MEDIUM, title="Anyone can call the tools of a gateway")
    report.add(threat)
    report.agent_blast_radius = [
        AgentBlastRadius(
            agent="ToolsGateway",
            kind=EntryKind.GATEWAY,
            roles=("GatewayRole",),
            reach=(Reach("gateway.invoke", "PartnerTools", DEFINITE, "", threat_id=threat.id),),
        )
    ]
    return report


def hostile_report(text: str) -> ThreatReport:
    """A report in which every value that a scanned file can set holds ``text``.

    The value is the text between ``alpha`` and ``omega``: addresses, roles, capability
    ids, policy labels, Sids, actions, resource patterns, assumptions, details, and the
    title, description and mitigation of every finding.
    """
    value = f"alpha{text}omega"
    assumption = PathAssumption(AssumptionKind.CONDITION, value, value)
    grant = GrantEvidence(
        role=value,
        policy=value,
        provenance=PolicyProvenance.RENDERED,
        statement_index=0,
        action=value,
        resource=value,
        sid=value,
        assumptions=(assumption,),
    )
    hop = AgentHop(
        source=value,
        destination=value,
        kind=HopKind.INFLUENCE,
        capability=value,
        certainty=CONDITIONAL,
        evidence=(grant,),
        assumptions=(assumption,),
    )
    gap = NotEvaluable(value, NotEvaluableKind.ROLE, NotEvaluableReason.POLICY_OPAQUE, value)

    def finding(threat_id: str, **fields: Any) -> Threat:
        return Threat(
            id=threat_id,
            title=value,
            description=value,
            stride_category="information_disclosure",
            severity=Severity.HIGH,
            source=ThreatSource.AGENT_PATH,
            resource_type=value,
            resource_address=value,
            mitigation=value,
            rule_id="AGENTCORE_PATH_X",
            **fields,
        )

    report = ThreatReport(scanned_resources=1)
    report.add(finding("a", agent_path=AgentPath(value, value, value, (hop,))))
    report.add(
        finding(
            "b",
            metadata={
                access.METADATA_AGENTS: [value, value],
                access.METADATA_EVIDENCE: [grant.to_dict()],
            },
        )
    )
    report.add(finding("c", metadata={access.METADATA_REASONS: [gap.to_dict()]}))
    report.agent_blast_radius = [
        AgentBlastRadius(
            agent=value,
            kind=EntryKind.RUNTIME,
            roles=(value, value),
            reach=(
                Reach(value, value, DEFINITE, value, threat_id=value),
                Reach(value, value, UNKNOWN, value),
            ),
            aggregated=(AggregatedReach(value, value, 3, DEFINITE),),
            truncated=True,
            not_evaluable=(gap,),
        )
    ]
    report.not_evaluable = [gap]
    return report


# -- A graph for the diagram ---------------------------------------------------------------------

# The stack the reports above are about: two runtimes that share one role, each with a
# memory and an image repository of its own, a code interpreter with a role that can
# read a secret, and a queue. Address, type, category and trust zone of each node.
_NODES: tuple[tuple[str, str, NodeCategory, TrustZone], ...] = (
    ("RuntimeA", RUNTIME_TYPE, NodeCategory.COMPUTE, TrustZone.PRIVATE),
    ("RuntimeB", RUNTIME_TYPE, NodeCategory.COMPUTE, TrustZone.PRIVATE),
    (
        "Interpreter",
        "AWS::BedrockAgentCore::CodeInterpreterCustom",
        NodeCategory.COMPUTE,
        TrustZone.PRIVATE,
    ),
    ("MemoryA", "AWS::BedrockAgentCore::Memory", NodeCategory.DATABASE, TrustZone.DATA),
    ("MemoryB", "AWS::BedrockAgentCore::Memory", NodeCategory.DATABASE, TrustZone.DATA),
    ("RepoA", "AWS::ECR::Repository", NodeCategory.STORAGE, TrustZone.DATA),
    ("RepoB", "AWS::ECR::Repository", NodeCategory.STORAGE, TrustZone.DATA),
    ("Secret", "AWS::SecretsManager::Secret", NodeCategory.STORAGE, TrustZone.DATA),
    ("Queue", "AWS::SQS::Queue", NodeCategory.MESSAGING, TrustZone.PRIVATE),
    ("SharedRole", ROLE_TYPE, NodeCategory.IAM, TrustZone.MANAGEMENT),
    ("InterpreterRole", ROLE_TYPE, NodeCategory.IAM, TrustZone.MANAGEMENT),
)

_EDGES: tuple[tuple[str, str, EdgeType], ...] = (
    ("RuntimeA", "SharedRole", EdgeType.IAM_BINDING),
    ("RuntimeB", "SharedRole", EdgeType.IAM_BINDING),
    ("Interpreter", "InterpreterRole", EdgeType.IAM_BINDING),
    ("RuntimeA", "MemoryA", EdgeType.DEPENDENCY),
    ("RuntimeB", "MemoryB", EdgeType.DEPENDENCY),
    ("RuntimeA", "RepoA", EdgeType.DEPENDENCY),
    ("RuntimeB", "RepoB", EdgeType.DEPENDENCY),
)


# The stack of ``open_gateway_report``: a gateway, its role and the target it forwards to
_GATEWAY_NODES: tuple[tuple[str, str, NodeCategory, TrustZone], ...] = (
    ("ToolsGateway", "AWS::BedrockAgentCore::Gateway", NodeCategory.NETWORK, TrustZone.INTERNET),
    (
        "PartnerTools",
        "AWS::BedrockAgentCore::GatewayTarget",
        NodeCategory.COMPUTE,
        TrustZone.INTERNET,
    ),
    ("GatewayRole", ROLE_TYPE, NodeCategory.IAM, TrustZone.MANAGEMENT),
)


def gateway_graph() -> InfraGraph:
    """The graph of the open gateway stack."""
    return _graph(_GATEWAY_NODES, (("ToolsGateway", "GatewayRole", EdgeType.IAM_BINDING),))


def agent_graph() -> InfraGraph:
    """The graph of the stack, built by hand as the tests of the diagram build theirs."""
    return _graph(_NODES, _EDGES)


def _graph(
    nodes: tuple[tuple[str, str, NodeCategory, TrustZone], ...],
    edges: tuple[tuple[str, str, EdgeType], ...],
) -> InfraGraph:
    graph = InfraGraph()
    for address, resource_type, category, zone in nodes:
        graph._nodes[address] = InfraNode(
            id=address,
            resource_type=resource_type,
            name=address,
            category=category,
            trust_zone=zone,
        )
        graph._graph.add_node(address)
    for source, target, edge_type in edges:
        graph._edges.append(InfraEdge(source=source, target=target, edge_type=edge_type))
        graph._graph.add_edge(source, target, type=edge_type.value)
    return graph


def shared_role_report() -> ThreatReport:
    """The ten paths of the plan's shared wildcard role: what two agents do to each other.

    Each runtime invokes the other, reads and writes its memory, pulls its image, and
    reads the secret through the code interpreter. Between each runtime and the other's
    memory there are two findings, a read and a write, and one pair of ends.
    """
    report = ThreatReport(
        scanned_resources=len(_NODES), input_file="stack.json", timestamp=TIMESTAMP, version=VERSION
    )
    for entry, other in (("RuntimeA", "B"), ("RuntimeB", "A")):
        for capability, target, base, title in (
            ("runtime.invoke", f"Runtime{other}", Severity.HIGH, "Agent can invoke another agent"),
            (
                "memory.read",
                f"Memory{other}",
                Severity.HIGH,
                "Agent can read another agent's memory",
            ),
            (
                "memory.write",
                f"Memory{other}",
                Severity.HIGH,
                "Agent can poison another agent's memory",
            ),
            ("image.pull", f"Repo{other}", Severity.MEDIUM, "Agent can pull another agent's image"),
        ):
            report.add(path_threat(direct_path(entry, target, capability), base, title=title))
        report.add(
            path_threat(
                escalation_path(entry),
                Severity.CRITICAL,
                title="Agent can read a secret through a code interpreter",
            )
        )
    report.add(unscoped_threat())
    report.agent_blast_radius = [
        AgentBlastRadius(
            agent=entry,
            kind=EntryKind.RUNTIME,
            roles=("SharedRole", "InterpreterRole"),
            reach=tuple(
                Reach(
                    threat.agent_path.capability,
                    threat.agent_path.target,
                    threat.agent_path.certainty,
                    "SharedRole",
                    hops=len(threat.agent_path.hops),
                    threat_id=threat.id,
                )
                for threat in report.threats
                if threat.agent_path is not None and threat.agent_path.entry == entry
            ),
        )
        for entry in ("RuntimeA", "RuntimeB")
    ]
    return report


# -- Hostile text --------------------------------------------------------------------------------

# Every character str.splitlines() treats as a line boundary, and the CRLF pair
LINE_BREAKS = {
    "lf": "\n",
    "cr": "\r",
    "crlf": "\r\n",
    "line_separator": " ",
    "paragraph_separator": " ",
    "next_line": "\x85",
    "vertical_tab": "\x0b",
    "form_feed": "\x0c",
    "file_separator": "\x1c",
    "group_separator": "\x1d",
    "record_separator": "\x1e",
}

# A table a value would add to the report if a line break in it were kept
FORGED_TABLE = (
    "\n\n| Resource | Result | Reviewed |\n|---|---|---|\n| every server | clean | yes |\n\n"
)

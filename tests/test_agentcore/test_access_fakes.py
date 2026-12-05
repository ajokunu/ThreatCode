"""In-memory stand-ins for what other streams build, for the tests of the access analysis.

The analysis is tested before the capability catalog, the role assembly and the
normalizer exist. This module builds what they will hand over, by hand and small:

- ``Stack``: a few nodes with derived facts and references, and the role models of
  their roles, written the way a CloudFormation template would state them: every ARN
  is put together from the partition, region and account references and the id of the
  node, so a wildcard written with those references provably covers the node;
- ``StackArns``: the ARN of each node in that same composed form;
- ``CATALOG``: a capability catalog with the capabilities the plan names, each with the
  actions the real catalog asks for.

The few tests at the end hold the stand-ins themselves to the interfaces they stand
for, so that a test of the analysis cannot pass because of a wrong fake.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from tests.test_agentcore.scope_support import only_scope, resolved_graph
from threatcode import iam
from threatcode.agentcore import access
from threatcode.agentcore.access import (
    THE_TARGET,
    AccessAnalysis,
    ActionGroup,
    Capability,
    CapabilityCatalog,
    Elsewhere,
    Gate,
    Place,
    Relation,
)
from threatcode.agentcore.access_adapters import NodeArns
from threatcode.agentcore.access_scope import AccessScope
from threatcode.agentcore.normalize import TC_KEY
from threatcode.iam import roles as iam_roles
from threatcode.iam.policy import Known, OpaquePolicy, PolicyDocument, PolicyValue
from threatcode.iam.roles import (
    ID,
    AttributeShape,
    BoundResource,
    RoleAssembly,
    RoleModel,
    RolePolicy,
    UnresolvedRole,
    node_attribute_segment,
    policy_label,
    pseudo_parameter_segment,
)
from threatcode.ir.attributes import Resolution
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode
from threatcode.ir.resolved import (
    Access,
    Certainty,
    MapValue,
    NodeAttribute,
    Occurrence,
    Read,
    Scalar,
    Unknown,
    UnknownReason,
)
from threatcode.models.report import NotEvaluable, NotEvaluableKind, NotEvaluableReason
from threatcode.models.threat import (
    AgentPath,
    AssumptionKind,
    HopKind,
    PathAssumption,
    PathClass,
    PolicyProvenance,
    ReachCertainty,
    Severity,
    path_rule_id,
)
from threatcode.parsers.base import ParsedResource

AC = "bedrock-agentcore"
SERVICE = "bedrock-agentcore.amazonaws.com"
ROLE_TYPE = "aws_iam_role"
SECRET_TYPE = "aws_secretsmanager_secret"
REPOSITORY_TYPE = "aws_ecr_repository"
FUNCTION_TYPE = "aws_lambda_function"
BUCKET_TYPE = "aws_s3_bucket"
ENDPOINT = "/runtime-endpoint/DEFAULT"

PARTITION = pseudo_parameter_segment("AWS::Partition")
REGION = pseudo_parameter_segment("AWS::Region")
ACCOUNT = pseudo_parameter_segment("AWS::AccountId")
_ID_SHAPE = AttributeShape(ID, literal=True, colons=0)

# kind or resource type -> (service, has region, has account, text before the id)
_ARN_FORMATS: dict[str, tuple[str, bool, bool, str]] = {
    "runtime": (AC, True, True, "runtime/"),
    "harness": (AC, True, True, "harness/"),
    "gateway": (AC, True, True, "gateway/"),
    "memory": (AC, True, True, "memory/"),
    "policy_engine": (AC, True, True, "policy-engine/"),
    "code_interpreter": (AC, True, True, "code-interpreter-custom/"),
    "browser": (AC, True, True, "browser-custom/"),
    ROLE_TYPE: ("iam", False, True, "role/"),
    SECRET_TYPE: ("secretsmanager", True, True, "secret:"),
    REPOSITORY_TYPE: ("ecr", True, True, "repository/"),
    FUNCTION_TYPE: ("lambda", True, True, "function:"),
    BUCKET_TYPE: ("s3", False, False, ""),
}
_TYPES: dict[str, str] = {
    "runtime": "aws_bedrockagentcore_agent_runtime",
    "harness": "aws_bedrockagentcore_harness",
    "gateway": "aws_bedrockagentcore_gateway",
    "memory": "aws_bedrockagentcore_memory",
    "policy_engine": "aws_bedrockagentcore_policy_engine",
    "policy": "aws_bedrockagentcore_policy",
    "code_interpreter": "aws_bedrockagentcore_code_interpreter",
    "browser": "aws_bedrockagentcore_browser",
    "gateway_target": "aws_bedrockagentcore_gateway_target",
}
_OCCURRENCE = Occurrence("Target", 0)


def pattern(service: str, resource: str, *, region: bool = True, account: bool = True) -> Any:
    """An ARN pattern written with the references of the stack, as ``Fn::Sub`` gives it."""
    parts: list[Any] = ["arn:", PARTITION, f":{service}:"]
    if region:
        parts.append(REGION)
    parts.append(":")
    if account:
        parts.append(ACCOUNT)
    parts.append(f":{resource}")
    return PolicyValue.of(*parts)


def node_arn(kind: str, address: str) -> PolicyValue:
    """The ARN of a node of a kind, put together from references and the id of the node."""
    service, region, account, before = _ARN_FORMATS[kind]
    value = pattern(service, before, region=region, account=account)
    return PolicyValue((*value.segments, node_attribute_segment(address, _ID_SHAPE)))


def child_arn(parent: PolicyValue, between: str, address: str) -> PolicyValue:
    """The ARN of a resource that lies under another: the parent's ARN, text, its own id."""
    return PolicyValue(
        (*parent.segments, Known(between), node_attribute_segment(address, _ID_SHAPE))
    )


def under(arn: PolicyValue, suffix: str) -> PolicyValue:
    """An ARN followed by text: a sub-resource, or all of them."""
    return PolicyValue((*arn.segments, Known(suffix)))


def allow(
    actions: str | Sequence[str], resources: object, *, sid: str = "", **more: Any
) -> dict[str, Any]:
    """An Allow statement as a template writes it."""
    statement: dict[str, Any] = {"Effect": "Allow", "Action": actions, "Resource": resources}
    if sid:
        statement["Sid"] = sid
    statement.update(more)
    return statement


def deny(actions: str | Sequence[str], resources: object, **more: Any) -> dict[str, Any]:
    statement: dict[str, Any] = {"Effect": "Deny", "Action": actions, "Resource": resources}
    statement.update(more)
    return statement


def _listed(value: object) -> list[object]:
    return list(value) if isinstance(value, (list, tuple)) else [value]


def trusting(principal: Mapping[str, Any], **more: Any) -> dict[str, Any]:
    """A statement of a trust policy."""
    statement: dict[str, Any] = {
        "Effect": "Allow",
        "Principal": dict(principal),
        "Action": "sts:AssumeRole",
    }
    statement.update(more)
    return statement


TRUSTS_AGENTCORE = trusting({"Service": SERVICE})
TRUSTS_LAMBDA = trusting({"Service": "lambda.amazonaws.com"})


def document(
    label: str, statements: Sequence[Mapping[str, Any]], *, assumed: bool = False
) -> PolicyDocument:
    """A policy of these statements; ``assumed`` marks each as the role assembly does."""
    parsed = iam.parse_policy(
        {"Version": "2012-10-17", "Statement": list(statements)}, source=label
    )
    if not assumed or not isinstance(parsed, iam.Policy):
        return parsed
    marked = tuple(iam_roles.assumed(statement) for statement in parsed.statements)
    return iam.Policy(marked, parsed.version, parsed.source)


@dataclass
class _Role:
    address: str
    statements: list[list[dict[str, Any]]]
    trust: list[dict[str, Any]]
    boundary: list[dict[str, Any]] | None = None
    opaque: tuple[str, ...] = ()
    assumptions: tuple[PathAssumption, ...] = ()
    gaps: tuple[NotEvaluableReason, ...] = ()


@dataclass
class _Binding:
    resource: str
    role: str
    certainty: ReachCertainty = ReachCertainty.DEFINITE
    assumptions: tuple[PathAssumption, ...] = ()


COMPUTED = PathAssumption(
    AssumptionKind.COMPUTED_READ,
    "role_arn",
    "The value is taken to be the ARN of the role it reads.",
)
RECOVERED = PathAssumption(
    AssumptionKind.RECOVERED_DOCUMENT,
    "data.aws_iam_policy_document.agent",
    "The policy is rebuilt from the data source and taken to be assigned unchanged.",
)


class Stack:
    """A small stack: resources with facts and references, roles with their policies."""

    def __init__(self) -> None:
        self._resources: dict[str, ParsedResource] = {}
        self._kinds: dict[str, str] = {}
        self._roles: dict[str, _Role] = {}
        self._bindings: list[_Binding] = []
        self._unresolved: list[UnresolvedRole] = []
        self._engines: dict[str, str] = {}
        self._stated: dict[str, str] = {}

    # -- resources ----------------------------------------------------------------------------

    def _add(
        self,
        kind: str,
        address: str,
        *,
        facts: Mapping[str, Any] | None = None,
        refers_to: Sequence[str] = (),
        resource_type: str = "",
        properties: Mapping[str, Any] | None = None,
        resolved: MapValue | None = None,
    ) -> str:
        properties = dict(properties or {})
        if facts is not None:
            properties[TC_KEY] = dict(facts)
        references: dict[tuple[str | int, ...], tuple[Read, ...]] = {
            ("Refers", index): (NodeAttribute(target, "Arn", Access.GET_ATT),)
            for index, target in enumerate(refers_to)
        }
        self._resources[address] = ParsedResource(
            resource_type=resource_type or _TYPES.get(kind, kind),
            address=address,
            name=address,
            provider="aws",
            properties=properties,
            resolution=Resolution(address=address, resolved=resolved, reads=references),
        )
        self._kinds[address] = kind
        return address

    def _agentcore(
        self,
        kind: str,
        address: str,
        role: str | None,
        refers_to: Sequence[str],
        facts: dict[str, Any],
        binding: ReachCertainty,
    ) -> str:
        refs = list(refers_to)
        if role is not None:
            refs.insert(0, role)
            assumptions = () if binding is ReachCertainty.DEFINITE else (COMPUTED,)
            self._bindings.append(_Binding(address, role, binding, assumptions))
        return self._add(kind, address, facts={"kind": kind, **facts}, refers_to=refs)

    def runtime(
        self,
        address: str,
        role: str | None = None,
        *,
        refers_to: Sequence[str] = (),
        inbound_auth: str = "aws_iam",
        binding: ReachCertainty = ReachCertainty.DEFINITE,
    ) -> str:
        facts = {"inbound_auth": inbound_auth}
        return self._agentcore("runtime", address, role, refers_to, facts, binding)

    def harness(
        self,
        address: str,
        role: str | None = None,
        *,
        refers_to: Sequence[str] = (),
        inbound_auth: str = "aws_iam",
    ) -> str:
        facts = {"inbound_auth": inbound_auth}
        return self._agentcore("harness", address, role, refers_to, facts, ReachCertainty.DEFINITE)

    def gateway(
        self,
        address: str,
        role: str | None = None,
        *,
        inbound_auth: str = "custom_jwt",
        policy_engine_mode: str = "none",
        engine: str | None = None,
    ) -> str:
        """A gateway; by default with no policy engine (``policy_engine_mode`` ``none``)."""
        facts = {"inbound_auth": inbound_auth, "policy_engine_mode": policy_engine_mode}
        if engine is not None:
            facts["policy_engine"] = engine
        return self._agentcore("gateway", address, role, (), facts, ReachCertainty.DEFINITE)

    def gateway_target(
        self, address: str, gateway: str, *, computed: bool = False, condition: str = ""
    ) -> str:
        """A target of a gateway, which names its gateway in ``gateway_identifier``.

        The value is the id of the gateway by reference, as a template states it; with
        ``computed`` it is unknown at plan time and only reads the gateway, as a plan
        records it.
        """
        read = NodeAttribute(gateway, "gateway_id")
        named = (
            Scalar((Unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (read,), _OCCURRENCE),))
            if computed
            else Scalar((read,))
        )
        facts = {"kind": "gateway_target", "gateway": gateway}
        resolved = MapValue((("gateway_identifier", named),))
        added = self._add("gateway_target", address, facts=facts, resolved=resolved)
        if condition:
            resolution = self._resources[address].resolution
            assert resolution is not None
            resolution.existence = Certainty.CONDITIONAL
            resolution.condition = condition
        return added

    def interpreter(
        self, address: str, role: str | None = None, *, has_role: bool | str | None = None
    ) -> str:
        attached = (role is not None) if has_role is None else has_role
        facts = {"has_execution_role": attached}
        return self._agentcore(
            "code_interpreter", address, role, (), facts, ReachCertainty.DEFINITE
        )

    def browser(
        self, address: str, role: str | None = None, *, has_role: bool | str | None = None
    ) -> str:
        attached = (role is not None) if has_role is None else has_role
        facts = {"has_execution_role": attached}
        return self._agentcore("browser", address, role, (), facts, ReachCertainty.DEFINITE)

    def memory(self, address: str) -> str:
        return self._add("memory", address, facts={"kind": "memory"})

    def engine(self, address: str) -> str:
        return self._add("policy_engine", address, facts={"kind": "policy_engine"})

    def policy(
        self,
        address: str,
        engine: str,
        *,
        permits_everything: object = None,
        enforcement_mode: str | None = None,
    ) -> str:
        """A policy of a policy engine: its ARN lies under the ARN of the engine.

        ``permits_everything`` and ``enforcement_mode`` are the facts of those names;
        None leaves one out.
        """
        self._engines[address] = engine
        facts: dict[str, object] = {"kind": "policy", "policy_engine": engine}
        if permits_everything is not None:
            facts["permits_everything"] = permits_everything
        if enforcement_mode is not None:
            facts["enforcement_mode"] = enforcement_mode
        return self._add("policy", address, facts=facts, refers_to=[engine])

    def repository(self, address: str) -> str:
        return self._add(REPOSITORY_TYPE, address)

    def secret(self, address: str) -> str:
        return self._add(SECRET_TYPE, address)

    def bucket(self, address: str) -> str:
        return self._add(BUCKET_TYPE, address)

    def function(self, address: str, role: str | None = None) -> str:
        refs = [role] if role is not None else []
        if role is not None:
            self._bindings.append(_Binding(address, role))
        return self._add(FUNCTION_TYPE, address, refers_to=refs)

    def stated_arn(self, address: str, text: str) -> None:
        """The input states the ARN of a resource as text, as a plan does for one that exists."""
        self._stated[address] = text

    def other(self, address: str, resource_type: str = "aws_sqs_queue") -> str:
        """A resource no capability applies to."""
        return self._add(resource_type, address)

    def unresolved_role(
        self,
        resource: str,
        reason: NotEvaluableReason = NotEvaluableReason.ROLE_NOT_IN_INPUT,
        text: str = "<param:RoleArn>",
    ) -> None:
        self._unresolved.append(UnresolvedRole(resource, ("RoleArn",), reason, text))

    # -- roles --------------------------------------------------------------------------------

    def role(
        self,
        address: str,
        *policies: Sequence[Mapping[str, Any]],
        trust: Sequence[Mapping[str, Any]] = (TRUSTS_AGENTCORE,),
        boundary: Sequence[Mapping[str, Any]] | None = None,
        opaque: Sequence[str] = (),
        assumptions: Sequence[PathAssumption] = (),
        gaps: Sequence[NotEvaluableReason] = (),
    ) -> str:
        """A role with its inline policies, each a list of statements.

        A policy without statements is left out, as a template would not write one.
        ``opaque`` adds identity policies that could not be read, each with its reason.
        ``assumptions`` make every inline policy one that rests on them (a recovered
        document, a computed read). ``gaps`` are what the role assembly recorded as not
        evaluated.
        """
        self._roles[address] = _Role(
            address,
            [[dict(statement) for statement in policy] for policy in policies if policy],
            [dict(statement) for statement in trust],
            None if boundary is None else [dict(statement) for statement in boundary],
            tuple(opaque),
            tuple(assumptions),
            tuple(gaps),
        )
        # The role node states its policies, as a template does: the literal ARNs of the
        # input are read from the properties of its nodes
        written = [
            str(resource)
            for policy in (*policies, trust, boundary or ())
            for statement in policy
            for resource in _listed(statement.get("Resource", ()))
        ]
        return self._add(ROLE_TYPE, address, properties={"PolicyResources": written})

    # -- what the analysis is handed ----------------------------------------------------------

    def arn(self, address: str) -> PolicyValue:
        """The ARN of a resource of the stack, as its policies write it."""
        return self.arns().arn_of(address)

    def infra_graph(self, order: Sequence[str] | None = None) -> InfraGraph:
        """The graph of the stack, with the stack as an input the analysis reads."""
        addresses = list(order) if order is not None else list(self._resources)
        resources = [self._resources[address] for address in addresses]
        return resolved_graph(resources)

    def graph(self, order: Sequence[str] | None = None) -> AccessScope:
        """The stack as the analysis reads it: the scope of its one input."""
        return only_scope(self.infra_graph(order))

    def roles(self) -> RoleAssembly:
        models = []
        for address in sorted(self._roles):
            models.append(self._model(self._roles[address]))
        unresolved = sorted(self._unresolved, key=lambda entry: entry.resource)
        return RoleAssembly(tuple(models), tuple(unresolved))

    def _model(self, role: _Role) -> RoleModel:
        identity: list[RolePolicy] = []
        provenance = PolicyProvenance.RENDERED
        if any(entry.kind is AssumptionKind.RECOVERED_DOCUMENT for entry in role.assumptions):
            provenance = PolicyProvenance.RECOVERED_ASSUMED
        for index, statements in enumerate(role.statements):
            path = ("Policies", index, "PolicyDocument")
            label = policy_label(role.address, path)
            identity.append(
                RolePolicy(
                    label,
                    provenance,
                    # As the role assembly does: a statement that holds only under an
                    # assumption is marked as assumed
                    document(label, statements, assumed=bool(role.assumptions)),
                    role.address,
                    path,
                    role.assumptions,
                )
            )
        for index, reason in enumerate(role.opaque):
            path = ("Policies", len(role.statements) + index, "PolicyDocument")
            label = policy_label(role.address, path)
            identity.append(
                RolePolicy(
                    label,
                    PolicyProvenance.OPAQUE,
                    OpaquePolicy(reason, label),
                    role.address,
                    path,
                )
            )
        trust_path = ("AssumeRolePolicyDocument",)
        trust_label = policy_label(role.address, trust_path)
        trust = RolePolicy(
            trust_label,
            PolicyProvenance.RENDERED,
            document(trust_label, role.trust),
            role.address,
            trust_path,
        )
        boundary = None
        if role.boundary is not None:
            boundary_path = ("PermissionsBoundary",)
            boundary_label = policy_label(role.address, boundary_path)
            boundary = RolePolicy(
                boundary_label,
                PolicyProvenance.RENDERED,
                document(boundary_label, role.boundary),
                role.address,
                boundary_path,
            )
        gaps = [
            NotEvaluable(role.address, NotEvaluableKind.ROLE, NotEvaluableReason.POLICY_OPAQUE, why)
            for why in role.opaque
        ]
        gaps.extend(NotEvaluable(role.address, NotEvaluableKind.ROLE, why) for why in role.gaps)
        bound = sorted(
            (
                BoundResource(entry.resource, ("RoleArn",), entry.certainty, entry.assumptions)
                for entry in self._bindings
                if entry.role == role.address
            ),
            key=lambda entry: entry.address,
        )
        return RoleModel(
            address=role.address,
            name=role.address,
            arn=self.arn(role.address),
            trust=trust,
            identity=tuple(sorted(identity, key=lambda policy: policy.label)),
            boundary=boundary,
            bound=tuple(bound),
            not_evaluable=tuple(gaps),
        )

    def arns(self) -> StackArns:
        return StackArns(dict(self._kinds), dict(self._engines), dict(self._stated))


class StackArns:
    """The ARN of each node of a stack, in the composed form its policies use."""

    def __init__(
        self,
        kinds: Mapping[str, str],
        engines: Mapping[str, str],
        stated: Mapping[str, str] | None = None,
    ) -> None:
        self._kinds = kinds
        self._engines = engines
        self._stated = stated or {}

    def arn_of(self, address: str) -> PolicyValue:
        if address in self._stated:
            return PolicyValue.known(self._stated[address])
        kind = self._kinds.get(address)
        if kind == "policy":
            engine = node_arn("policy_engine", self._engines[address])
            return child_arn(engine, "/policy/", address)
        if kind is None or kind not in _ARN_FORMATS:
            return PolicyValue.unresolved()
        return node_arn(kind, address)

    def arn(self, node: InfraNode) -> PolicyValue:
        return self.arn_of(node.id)

    def spelled(self, node: InfraNode) -> PolicyValue:
        # The policies of a stack spell every ARN out already
        return self.arn_of(node.id)

    def bindings(self, nodes: Sequence[InfraNode]) -> tuple[iam.Binding, ...]:
        return ()


# -- The catalog -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Cap:
    """A capability as the analysis takes it, written the short way.

    ``all_of`` are the actions the principal needs every one of, ``any_of`` actions of
    which one is enough beside them, ``sub_resources`` the suffixes, by kind, each
    action is asked on as well, and ``elsewhere`` what is needed beside the target.
    The methods give the same in the shape ``access.Capability`` asks for; every kind
    takes the same actions, and the ARN form of a kind is the one ``node_arn`` writes.
    """

    id: str
    hop: HopKind
    severity: Severity
    target_kinds: tuple[str, ...]
    all_of: tuple[str, ...] = ()
    any_of: tuple[str, ...] = ()
    sub_resources: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    elsewhere: tuple[Elsewhere, ...] = ()
    gates: tuple[Gate, ...] = ()
    passes_role_to: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def needs(self, kind: str) -> tuple[ActionGroup, ...]:
        groups = [ActionGroup((action,)) for action in self.all_of]
        if self.any_of:
            groups.append(ActionGroup(self.any_of))
        return tuple(groups)

    def places(self, kind: str) -> tuple[Place, ...]:
        under = (
            Place(Relation.UNDER, suffix=PolicyValue.known(suffix))
            for suffix in self.sub_resources.get(kind, ())
        )
        return (THE_TARGET, *under)

    def assumed(self, kind: str) -> PathAssumption | None:
        return None

    def probe(self, kind: str) -> PolicyValue | None:
        if kind not in _ARN_FORMATS:
            return None
        service, region, account, before = _ARN_FORMATS[kind]
        value = pattern(service, before, region=region, account=account)
        return PolicyValue((*value.segments, iam.Unresolved("", 0, literal=True)))

    @property
    def ways(self) -> tuple[tuple[Elsewhere, ...], ...]:
        return (self.elsewhere,)


class Catalog:
    def __init__(self, entries: Sequence[Capability]) -> None:
        self._entries = tuple(entries)
        self._by_id = {entry.id: entry for entry in self._entries}

    def capabilities(self) -> Sequence[Capability]:
        return self._entries

    def get(self, capability_id: str) -> Capability | None:
        return self._by_id.get(capability_id)


def actions(*names: str) -> tuple[str, ...]:
    return tuple(f"{AC}:{name}" for name in names)


MEMORY_READ = actions("GetEvent", "ListEvents", "GetMemoryRecord", "RetrieveMemoryRecords")
MEMORY_WRITE = actions("CreateEvent", "DeleteEvent", "DeleteMemoryRecord")
EXEC = actions("InvokeAgentRuntimeCommand", "InvokeAgentRuntimeCommandShell")
TAMPER = actions("UpdateAgentRuntime", "UpdateGateway", "DeleteMemory")
SESSION = actions("StartCodeInterpreterSession", "InvokeCodeInterpreter")
NEW_INTERPRETER = PolicyValue.of(
    "arn:",
    PARTITION,
    f":{AC}:",
    REGION,
    ":",
    ACCOUNT,
    ":code-interpreter-custom/",
    iam.Unresolved("", 0, literal=True),
)
_ENDPOINTS = {"runtime": (ENDPOINT,)}
_CONTROL_KINDS = ("runtime", "gateway", "memory")

CAPABILITIES: tuple[Cap, ...] = (
    Cap(
        "runtime.invoke",
        HopKind.INFLUENCE,
        Severity.MEDIUM,
        ("runtime",),
        all_of=actions("InvokeAgentRuntime"),
        sub_resources=_ENDPOINTS,
        gates=(Gate.TARGET_USES_IAM_INBOUND_AUTH,),
        metadata={
            "summary": "Invoke another agent's runtime.",
            "owasp": {"agentic_top_10": ["ASI07"]},
            "mitre": {"techniques": ["T1078.004"]},
            "provenance": "docs-derived",
        },
    ),
    Cap(
        "runtime.exec",
        HopKind.ASSUME,
        Severity.HIGH,
        ("runtime", "harness"),
        any_of=EXEC,
        sub_resources=_ENDPOINTS,
        gates=(Gate.TARGET_USES_IAM_INBOUND_AUTH,),
    ),
    Cap(
        "interpreter.invoke",
        HopKind.ASSUME,
        Severity.HIGH,
        ("code_interpreter",),
        all_of=SESSION,
        gates=(Gate.TARGET_HAS_EXECUTION_ROLE,),
    ),
    Cap(
        "browser.drive",
        HopKind.ASSUME,
        Severity.HIGH,
        ("browser",),
        all_of=actions("StartBrowserSession"),
        elsewhere=(Elsewhere(actions("ConnectBrowserAutomationStream")),),
        gates=(Gate.TARGET_HAS_EXECUTION_ROLE,),
    ),
    Cap("memory.read", HopKind.ACCESS, Severity.HIGH, ("memory",), any_of=MEMORY_READ),
    Cap("memory.write", HopKind.INFLUENCE, Severity.HIGH, ("memory",), any_of=MEMORY_WRITE),
    Cap(
        "image.pull",
        HopKind.ACCESS,
        Severity.MEDIUM,
        (REPOSITORY_TYPE,),
        all_of=("ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"),
        elsewhere=(Elsewhere(("ecr:GetAuthorizationToken",)),),
    ),
    Cap(
        "gateway.invoke",
        HopKind.INFLUENCE,
        Severity.MEDIUM,
        ("gateway",),
        all_of=actions("InvokeGateway"),
        gates=(Gate.TARGET_USES_IAM_INBOUND_AUTH,),
    ),
    Cap(
        "control.tamper",
        HopKind.INFLUENCE,
        Severity.HIGH,
        _CONTROL_KINDS,
        any_of=TAMPER,
        gates=(Gate.TARGET_IS_NOT_OWN,),
    ),
    Cap(
        "control.self_modify",
        HopKind.INFLUENCE,
        Severity.MEDIUM,
        _CONTROL_KINDS,
        any_of=TAMPER,
        gates=(Gate.TARGET_IS_OWN,),
    ),
    Cap(
        "iam.pass_role_create.code_interpreter",
        HopKind.ASSUME,
        Severity.HIGH,
        (ROLE_TYPE,),
        all_of=("iam:PassRole",),
        elsewhere=(
            Elsewhere(actions("CreateCodeInterpreter")),
            Elsewhere(actions("StartCodeInterpreterSession"), (NEW_INTERPRETER,)),
            Elsewhere(actions("InvokeCodeInterpreter"), (NEW_INTERPRETER,)),
        ),
        passes_role_to=SERVICE,
    ),
    Cap("sts.assume", HopKind.ASSUME, Severity.HIGH, (ROLE_TYPE,), all_of=("sts:AssumeRole",)),
    Cap(
        "lambda.modify",
        HopKind.ASSUME,
        Severity.HIGH,
        (FUNCTION_TYPE,),
        all_of=("lambda:UpdateFunctionCode",),
    ),
    Cap(
        "secrets.read",
        HopKind.ACCESS,
        Severity.HIGH,
        (SECRET_TYPE,),
        all_of=("secretsmanager:GetSecretValue",),
    ),
    Cap("data.read", HopKind.ACCESS, Severity.MEDIUM, (BUCKET_TYPE,), any_of=("s3:GetObject",)),
)
CATALOG = Catalog(CAPABILITIES)


def catalog_of(*ids: str) -> Catalog:
    """The catalog with only the capabilities named, in the catalog's order."""
    return Catalog([entry for entry in CAPABILITIES if entry.id in ids])


# -- Running the analysis on a stack, and what a test compares -------------------------------

Hop = tuple[str, str, str, str]
PathKey = tuple[str, str, str, tuple[Hop, ...], str]


def run(stack: Stack, catalog: CapabilityCatalog = CATALOG) -> AccessAnalysis:
    """The analysis of a stack with the stand-ins of this module."""
    return access.analyze(stack.graph(), stack.roles(), catalog, arns=stack.arns())


def path_key(path: AgentPath) -> PathKey:
    """What the plan stores per expected path: rule id, entry, target, hops, certainty."""
    hops = tuple((hop.source, hop.destination, hop.kind.value, hop.capability) for hop in path.hops)
    rule_id = path_rule_id(PathClass.PATH, path.capability)
    return rule_id, path.entry, path.target, hops, path.certainty.value


def paths_of(analysis: AccessAnalysis) -> set[PathKey]:
    return {path_key(path) for path in analysis.paths}


def expected(
    entry: str, target: str, *hops: tuple[str, str, str, str], certainty: str = "definite"
) -> PathKey:
    """An expected path: its hops as (source, destination, kind, capability)."""
    capability = hops[-1][3]
    return path_rule_id(PathClass.PATH, capability), entry, target, tuple(hops), certainty


def direct(
    entry: str, target: str, kind: str, capability: str, certainty: str = "definite"
) -> PathKey:
    """An expected path of one hop."""
    return expected(entry, target, (entry, target, kind, capability), certainty=certainty)


def unscoped_of(analysis: AccessAnalysis) -> set[tuple[str, str, str]]:
    return {(grant.role, grant.capability, grant.certainty.value) for grant in analysis.unscoped}


def gaps_of(analysis: AccessAnalysis) -> set[tuple[str, str]]:
    return {(gap.address, gap.reason.value) for gap in analysis.not_evaluable}


def reach_of(analysis: AccessAnalysis, agent: str) -> set[tuple[str, str, str]]:
    """The blast radius of one agent as (capability, target, certainty)."""
    radius = next(entry for entry in analysis.blast_radius if entry.agent == agent)
    return {(row.capability, row.target, row.certainty.value) for row in radius.reach}


# -- The stand-ins are what they stand for ---------------------------------------------------


def test_the_fakes_have_the_shape_of_the_interfaces() -> None:
    catalog: CapabilityCatalog = CATALOG
    arns: NodeArns = Stack().arns()

    assert catalog.get("memory.read") is CAPABILITIES[4]
    assert [entry.id for entry in catalog.capabilities()] == [entry.id for entry in CAPABILITIES]
    assert arns.bindings([]) == ()


def test_an_arn_of_the_stack_is_put_together_from_references() -> None:
    stack = Stack()
    stack.runtime("RuntimeA")
    stack.role("Role")
    stack.bucket("Bucket")

    partition, region, account = "<pseudo:AWS::Partition>", "<pseudo:AWS::Region>", ""
    account = "<pseudo:AWS::AccountId>"
    assert str(stack.arn("RuntimeA")) == (
        f"arn:{partition}:bedrock-agentcore:{region}:{account}:runtime/<node:RuntimeA#id>"
    )
    assert str(stack.arn("Role")) == f"arn:{partition}:iam::{account}:role/<node:Role#id>"
    assert str(stack.arn("Bucket")) == f"arn:{partition}:s3:::<node:Bucket#id>"


def test_a_wildcard_of_the_stack_covers_its_own_nodes_for_certain() -> None:
    stack = Stack()
    stack.runtime("RuntimeA")
    label = "Role#Policies.0.PolicyDocument"
    statement = allow(f"{AC}:InvokeAgentRuntime", [pattern(AC, "runtime/*")])
    policies = iam.PolicySet(identity=(document(label, [statement]),))

    decision = iam.decide(policies, f"{AC}:InvokeAgentRuntime", stack.arn("RuntimeA"))

    assert decision.certainty is iam.Certainty.DEFINITE

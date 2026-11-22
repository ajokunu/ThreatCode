"""The capability catalog: what a set of IAM actions lets a role do.

The access analysis treats every agent as already prompt-injected and asks
what the agent's role reaches. A capability is one answer: a named thing a
role can do to a resource, the IAM actions that must be allowed for it, and
what that buys an attacker. The catalog is data. It evaluates no policy and
walks no graph; ``threatcode.agentcore.access`` does that.

For each capability the catalog states:

- ``needs``: the IAM actions, as a conjunction (all-of) of requirements, each
  of which is met by any one of its actions (any-of), and where each action
  must be allowed (``On``);
- ``targets``: the IAM resource types of the vendored service reference the
  capability applies to, with the kind of AgentCore resource or the
  CloudFormation and Terraform type that declares one;
- ``hop``: ``assume`` when the caller gains another role, which makes the hop
  transitive, or ``influence`` for a single hop that gains none;
- ``gates``: facts about the target that must hold for the hop to exist;
- severity, OWASP Agentic and ATT&CK ids, the registry facts it rests on, and
  its ``provenance``.

Every capability is ``docs-derived`` until the live lab has performed it: the
action sets come from AWS's service reference, AWS's documentation and the
published write-ups, and none has been run against an account by this project.
Where those sources leave open whether an action is enough on its own, the
catalog asks for more and says so under ``caveats``: a requirement that is too
strict loses a finding, one that is too loose invents one.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from threatcode.agentcore import snapshots
from threatcode.agentcore.model import (
    AGENTCORE_SERVICE_PRINCIPAL,
    IAM_ROLE_CLOUDFORMATION_TYPE,
    IAM_ROLE_TERRAFORM_TYPE,
    OPTIONAL_ROLE_KINDS,
    Kind,
    resource_type,
)
from threatcode.agentcore.validators import Citation
from threatcode.engine.mitre import TECHNIQUE_DB
from threatcode.models.threat import Severity

_ID_RE = re.compile(r"[a-z][a-z_]*(?:\.[a-z][a-z_]*)+")
_ASI_RE = re.compile(r"ASI(0[1-9]|10)")
_AC = "bedrock-agentcore"
PASS_ROLE = "iam:PassRole"


def _ac(*names: str) -> tuple[str, ...]:
    return tuple(f"{_AC}:{name}" for name in names)


class HopKind(str, Enum):
    ASSUME = "assume"
    """The caller gains another role; what that role reaches is reached too."""
    INFLUENCE = "influence"
    """One hop: the caller reads, changes or drives the target and gains no role."""


class Gains(str, Enum):
    """Which role an ``assume`` hop gives the caller."""

    TARGET_EXECUTION_ROLE = "target-execution-role"
    """The role the target runs as: code the caller runs inside it reads the credentials."""
    TARGET_ROLE = "target-role"
    """The target is the role: the caller assumes it, or passes it to a resource it runs."""


class Provenance(str, Enum):
    LIVE_PROVEN = "live-proven"
    """Performed against a real account by this project's lab."""
    DOCS_DERIVED = "docs-derived"
    """Derived from the service reference, the documentation and published write-ups."""


class On(str, Enum):
    """Where an action of a requirement must be allowed."""

    TARGET = "target"
    """On the target: its ARN of ``Target.resource_type`` and of each type in ``Target.also``."""
    NEW_RESOURCE = "new-resource"
    """On a resource the caller creates as part of the hop. Its ARN does not exist yet, so
    the grant must cover ARNs of ``Requirement.resource_types`` it cannot name."""
    CALLER_WORKLOAD_IDENTITY = "caller-workload-identity"
    """On the workload identity the caller presents, and its directory. The service creates
    it with the agent, so a template seldom names its ARN."""
    ANY_RESOURCE = "any-resource"
    """The action takes no resource type: only ``*`` scopes it."""


class Gate(str, Enum):
    """A fact about the target, or about the pair, without which the hop does not exist."""

    TARGET_USES_IAM_INBOUND_AUTH = "target-uses-iam-inbound-auth"
    TARGET_HAS_EXECUTION_ROLE = "target-has-execution-role"
    TARGET_ROLE_TRUSTS_AGENTCORE = "target-role-trusts-agentcore"
    TARGET_ROLE_TRUSTS_CALLER = "target-role-trusts-caller"
    TARGET_IS_NOT_OWN = "target-is-not-own"
    TARGET_IS_OWN = "target-is-own"


@dataclass(frozen=True)
class GateInfo:
    meaning: str
    fact: str | None = None
    """The derived fact of the target that decides the gate, when one does."""
    value: str | None = None
    """The value of that fact that opens the gate, as ``tc_facts`` writes values."""
    facts: tuple[str, ...] = ()
    """Registry facts the gate rests on."""


GATES: Mapping[Gate, GateInfo] = MappingProxyType(
    {
        Gate.TARGET_USES_IAM_INBOUND_AUTH: GateInfo(
            "The target authenticates callers with SigV4. A runtime, a harness or a gateway "
            "with a JWT authorizer rejects a call that is only signed, so IAM permissions do "
            "not reach it. An unknown inbound auth leaves the hop unproven, never open.",
            fact="inbound_auth",
            value="aws_iam",
            facts=(
                "research.beyondtrust.jwt-runtime-not-reachable",
                "cfn.runtime.inbound-auth-shape",
                "aws.policy.aws-iam-principal",
            ),
        ),
        Gate.TARGET_HAS_EXECUTION_ROLE: GateInfo(
            "An execution role is attached to the code interpreter or the browser. Without "
            "one there are no credentials in the microVM and the hop gains nothing.",
            fact="has_execution_role",
            value="true",
            facts=("research.beyondtrust.role-optional", "aws.mmds.credentials"),
        ),
        Gate.TARGET_ROLE_TRUSTS_AGENTCORE: GateInfo(
            f"The trust policy of the role lets the service principal "
            f"{AGENTCORE_SERVICE_PRINCIPAL} assume it. iam:PassRole on a role the service "
            "cannot assume creates nothing that runs as it.",
            facts=(
                "research.beyondtrust.agentcore-service-principal",
                "iam.agentcore.operation-actions",
            ),
        ),
        Gate.TARGET_ROLE_TRUSTS_CALLER: GateInfo(
            "The trust policy of the role allows the caller's role to assume it. An identity "
            "policy that allows sts:AssumeRole is not enough on its own.",
            facts=("iam.escalation-actions",),
        ),
        Gate.TARGET_IS_NOT_OWN: GateInfo(
            "The target is not the entry itself nor a resource its properties refer to.",
        ),
        Gate.TARGET_IS_OWN: GateInfo(
            "The target is the entry itself or a resource its properties refer to.",
        ),
    }
)


@dataclass(frozen=True)
class Requirement:
    """One thing the caller's role must be allowed: any one of ``any_of``, where ``on`` says."""

    any_of: tuple[str, ...]
    """IAM actions as AWS spells them. Being allowed one of them meets the requirement; on
    a target only the actions that apply to its resource type count."""
    on: On = On.TARGET
    resource_types: tuple[str, ...] = ()
    """For ``NEW_RESOURCE`` and ``CALLER_WORKLOAD_IDENTITY``: the IAM resource types, as
    ``service:name``, on every one of which the action must be allowed."""
    with_pass_role: tuple[str, ...] = ()
    """The actions of ``any_of`` whose request always names a role: each counts only when
    iam:PassRole is also allowed on the role the target runs as."""
    note: str = ""


@dataclass(frozen=True)
class Target:
    """A type of resource a capability applies to."""

    resource_type: str
    """The IAM resource type of the vendored service reference, as ``service:name``."""
    kind: Kind | None = None
    """The kind of AgentCore resource that declares it, when the model has one."""
    also: tuple[str, ...] = ()
    """Further resource types of the same target the action must be allowed on as well,
    for example the endpoint of a runtime."""
    cloudformation_type: str = ""
    terraform_type: str = ""
    """The types that declare the target when it is not an AgentCore resource of the model.
    Empty when no vendored schema or no provider resource declares it."""
    caveat: str = ""
    """Set when the service reference does not list the resource type for the actions and
    the target rests on another cited source."""

    @property
    def declared_as(self) -> tuple[str, str]:
        """The CloudFormation type and the Terraform type that declare the target."""
        if self.kind is not None:
            names = resource_type(self.kind)
            return names.cloudformation, names.terraform
        return self.cloudformation_type, self.terraform_type

    @property
    def arn_formats(self) -> tuple[str, ...]:
        """The ARN formats of the resource type, from the vendored service reference."""
        service, _, name = self.resource_type.partition(":")
        found = snapshots.iam_resource_type(service, name)
        return found.arn_formats if found is not None else ()


@dataclass(frozen=True)
class Capability:
    id: str
    summary: str
    """What the caller can do, in one sentence."""
    hop: HopKind
    needs: tuple[Requirement, ...]
    """Every requirement must be met."""
    targets: tuple[Target, ...]
    severity: Severity
    owasp_agentic: tuple[str, ...]
    attack: tuple[str, ...]
    """ATT&CK technique ids."""
    facts: tuple[str, ...]
    """Ids of verified facts of the registry the capability rests on."""
    gates: tuple[Gate, ...] = ()
    gains: Gains | None = None
    """For an ``assume`` hop: which role the caller gains."""
    either: tuple[str, ...] = ()
    provenance: Provenance = Provenance.DOCS_DERIVED
    caveats: tuple[str, ...] = ()
    """What the sources leave open, and which way the catalog decided."""

    @property
    def actions(self) -> tuple[str, ...]:
        """Every IAM action the capability names, iam:PassRole of ``with_pass_role`` included."""
        found: list[str] = []
        for requirement in self.needs:
            found.extend(requirement.any_of)
            if requirement.with_pass_role:
                found.append(PASS_ROLE)
        return tuple(dict.fromkeys(found))

    @property
    def transitive(self) -> bool:
        return self.hop is HopKind.ASSUME


# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------

_RUNTIME = Target(f"{_AC}:runtime", Kind.RUNTIME, also=(f"{_AC}:runtime-endpoint",))
_HARNESS_BY_COMMAND = Target(
    f"{_AC}:harness",
    Kind.HARNESS,
    caveat=(
        "The vendored service reference scopes the two command actions to runtime and "
        "runtime-endpoint and not to harness. That a command is authorized against the "
        "harness ARN rests on the BeyondTrust write-up alone (fact "
        "research.beyondtrust.existing-resource-permissions). A harness also runs on a "
        "runtime whose ARN a template cannot name."
    ),
)
_GATEWAY = Target(f"{_AC}:gateway", Kind.GATEWAY)
_MEMORY = Target(f"{_AC}:memory", Kind.MEMORY)
_CODE_INTERPRETER = Target(f"{_AC}:code-interpreter-custom", Kind.CODE_INTERPRETER)
_BROWSER = Target(f"{_AC}:browser-custom", Kind.BROWSER)
_POLICY_ENGINE = Target(f"{_AC}:policy-engine", Kind.POLICY_ENGINE)
_POLICY = Target(f"{_AC}:policy", Kind.POLICY, also=(f"{_AC}:policy-engine",))
_WORKLOAD_IDENTITY = Target(
    f"{_AC}:workload-identity",
    Kind.WORKLOAD_IDENTITY,
    also=(f"{_AC}:workload-identity-directory",),
)
_VAULT = (f"{_AC}:token-vault",)
_API_KEY_PROVIDER = Target(
    f"{_AC}:apikeycredentialprovider", Kind.API_KEY_CREDENTIAL_PROVIDER, also=_VAULT
)
_OAUTH2_PROVIDER = Target(
    f"{_AC}:oauth2credentialprovider", Kind.OAUTH2_CREDENTIAL_PROVIDER, also=_VAULT
)
_PAYMENT_PROVIDER = Target(
    f"{_AC}:paymentcredentialprovider",
    also=_VAULT,
    cloudformation_type="AWS::BedrockAgentCore::PaymentCredentialProvider",
)
_PAYMENT_MANAGER = Target(
    f"{_AC}:payment-manager", cloudformation_type="AWS::BedrockAgentCore::PaymentManager"
)
_ROLE = Target(
    "iam:role",
    cloudformation_type=IAM_ROLE_CLOUDFORMATION_TYPE,
    terraform_type=IAM_ROLE_TERRAFORM_TYPE,
)
_ROLE_TO_ASSUME = Target(
    "sts:role",
    cloudformation_type=IAM_ROLE_CLOUDFORMATION_TYPE,
    terraform_type=IAM_ROLE_TERRAFORM_TYPE,
)
_LAMBDA = Target(
    "lambda:function",
    cloudformation_type="AWS::Lambda::Function",
    terraform_type="aws_lambda_function",
)
_SECRET = Target(
    "secretsmanager:Secret",
    cloudformation_type="AWS::SecretsManager::Secret",
    terraform_type="aws_secretsmanager_secret",
)
_REPOSITORY = Target(
    "ecr:repository",
    cloudformation_type="AWS::ECR::Repository",
    terraform_type="aws_ecr_repository",
)
_BUCKET_OBJECTS = Target(
    "s3:object", cloudformation_type="AWS::S3::Bucket", terraform_type="aws_s3_bucket"
)
_TABLE = Target(
    "dynamodb:table",
    cloudformation_type="AWS::DynamoDB::Table",
    terraform_type="aws_dynamodb_table",
)

# ---------------------------------------------------------------------------
# Action sets
# ---------------------------------------------------------------------------

_EXEC = _ac("InvokeAgentRuntimeCommand", "InvokeAgentRuntimeCommandShell")
_NEW_RUNTIME = (f"{_AC}:runtime", f"{_AC}:runtime-endpoint")
_CALLER_IDENTITY = (f"{_AC}:workload-identity", f"{_AC}:workload-identity-directory")

_MEMORY_READ = _ac(
    "GetEvent",
    "ListEvents",
    "ListSessions",
    "ListActors",
    "GetMemoryRecord",
    "ListMemoryRecords",
    "RetrieveMemoryRecords",
)
_MEMORY_WRITE = _ac(
    "CreateEvent",
    "DeleteEvent",
    "DeleteMemoryRecord",
    "BatchCreateMemoryRecords",
    "BatchUpdateMemoryRecords",
    "BatchDeleteMemoryRecords",
    "IngestData",
)
_VAULT_READ = _ac("GetResourceApiKey", "GetResourceOauth2Token", "GetResourcePaymentToken")
_TAMPER = _ac(
    "UpdateAgentRuntime",
    "UpdateGateway",
    "CreateGatewayTarget",
    "UpdateGatewayTarget",
    "PutResourcePolicy",
    "UpdatePolicyEngine",
    "UpdatePolicy",
    "DeletePolicy",
    "DeleteMemory",
)
_TAMPER_WITH_ROLE = _ac("UpdateAgentRuntime", "UpdateGateway")
_TAMPER_TARGETS = (
    Target(f"{_AC}:runtime", Kind.RUNTIME),
    _GATEWAY,
    _POLICY_ENGINE,
    _POLICY,
    _MEMORY,
)
_TAMPER_FACTS = (
    "iam.agentcore.control-plane",
    "iam.agentcore.operation-actions",
    "iam.agentcore.memory-ingestion",
    "aws.policy.update-gateway-disables",
)
_TAMPER_CAVEATS = (
    "UpdateAgentRuntime and UpdateGateway always name a role in the request (roleArn is "
    "required in the API reference of both, read on 2026-11-22), and the service reference "
    "lists iam:PassRole for both operations, so each counts only with iam:PassRole on the "
    "role the target runs as. AWS's page on enforcement modes speaks of UpdateGateway alone "
    "(fact aws.policy.update-gateway-disables); the catalog asks for both.",
    "UpdateHarness and UpdateMemory are not counted: the service reference lists further "
    "actions for their operations and no source read says which a plain request needs.",
    "CreateGatewayTarget and UpdateGatewayTarget are counted alone, although the service "
    "reference also lists SynchronizeGatewayTargets for their operations.",
)
_PASS_ROLE_FACTS = (
    "research.beyondtrust.new-resource-permissions",
    "research.beyondtrust.agentcore-service-principal",
    "research.beyondtrust.microvm-credentials",
    "iam.agentcore.operation-actions",
    "iam.escalation-actions",
)
_PASS_ROLE_CAVEAT = (
    "The action set is the one the BeyondTrust write-up found necessary. AWS's service "
    "reference agrees on iam:PassRole and the create action and lists fewer of the others, "
    "so a role may succeed with less than the catalog asks for. The condition key "
    "iam:PassedToService is not evaluated."
)


def _pass_role(
    suffix: str, what: str, needs: tuple[Requirement, ...], caveats: tuple[str, ...] = ()
) -> Capability:
    return Capability(
        id=f"iam.pass_role_create.{suffix}",
        summary=(
            f"Create {what} that runs as a role of the caller's choosing and read that "
            "role's credentials from inside it."
        ),
        hop=HopKind.ASSUME,
        gains=Gains.TARGET_ROLE,
        needs=(Requirement((PASS_ROLE,)), *needs),
        targets=(_ROLE,),
        gates=(Gate.TARGET_ROLE_TRUSTS_AGENTCORE,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI03",),
        attack=("T1548.005", "T1098.003"),
        facts=_PASS_ROLE_FACTS,
        caveats=(_PASS_ROLE_CAVEAT, *caveats),
    )


def _any(*names: str) -> Requirement:
    return Requirement(_ac(*names), On.ANY_RESOURCE)


def _new(resource_types: tuple[str, ...], *names: str) -> Requirement:
    return Requirement(_ac(*names), On.NEW_RESOURCE, resource_types)


_NEW_RUNTIME_STEPS = (
    _any("CreateAgentRuntime"),
    _new((f"{_AC}:runtime",), "CreateAgentRuntimeEndpoint"),
    _new(_CALLER_IDENTITY, "CreateWorkloadIdentity"),
    Requirement(_EXEC, On.NEW_RESOURCE, _NEW_RUNTIME),
)


def _control(
    capability_id: str, summary: str, gate: Gate, severity: Severity, owasp: tuple[str, ...]
) -> Capability:
    return Capability(
        id=capability_id,
        summary=summary,
        hop=HopKind.INFLUENCE,
        needs=(Requirement(_TAMPER, with_pass_role=_TAMPER_WITH_ROLE),),
        targets=_TAMPER_TARGETS,
        gates=(gate,),
        severity=severity,
        owasp_agentic=owasp,
        attack=("T1098", "T1548"),
        facts=_TAMPER_FACTS,
        caveats=_TAMPER_CAVEATS,
    )


# ---------------------------------------------------------------------------
# The catalog
# ---------------------------------------------------------------------------

CAPABILITIES: tuple[Capability, ...] = (
    Capability(
        id="runtime.invoke",
        summary="Invoke another agent's runtime, which then acts on input the caller chose.",
        hop=HopKind.INFLUENCE,
        needs=(Requirement(_ac("InvokeAgentRuntime")),),
        targets=(_RUNTIME,),
        gates=(Gate.TARGET_USES_IAM_INBOUND_AUTH,),
        severity=Severity.MEDIUM,
        owasp_agentic=("ASI07", "ASI03"),
        attack=("T1078.004",),
        facts=(
            "iam.agentcore.runtime-invoke",
            "aws.runtime.endpoint-authorization",
            "research.unit42.wildcard-role",
            "research.mitigant.four-statements",
        ),
        caveats=(
            "InvokeAgentRuntimeForUser is needed in addition only when the caller passes a "
            "user id, and InvokeAgentRuntimeWithWebSocketStream is a second way in whose "
            "requirements the service reference does not publish. Neither is counted, so a "
            "role that holds only one of them is not reported.",
            "Invoking a harness (InvokeHarness together with InvokeAgentRuntime) is not in "
            "the catalog: the runtime a harness runs on is not named in a template.",
        ),
    ),
    Capability(
        id="runtime.exec",
        summary=(
            "Run a shell command inside another agent's runtime, beside the agent and past "
            "its model and guardrails, and read its execution role's credentials there."
        ),
        hop=HopKind.ASSUME,
        gains=Gains.TARGET_EXECUTION_ROLE,
        needs=(Requirement(_EXEC),),
        targets=(_RUNTIME, _HARNESS_BY_COMMAND),
        gates=(Gate.TARGET_USES_IAM_INBOUND_AUTH,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI05", "ASI03"),
        attack=("T1651", "T1552.005"),
        facts=(
            "iam.agentcore.runtime-exec",
            "aws.runtime.command-exec",
            "aws.runtime.command-shell",
            "aws.runtime.endpoint-authorization",
            "research.beyondtrust.existing-resource-permissions",
            "research.beyondtrust.runtime-command-root",
            "research.beyondtrust.microvm-credentials",
        ),
        caveats=(
            "Command execution works on runtimes created after 2026-03-17 (fact "
            "aws.runtime.command-launch-date); a template does not show the creation date.",
        ),
    ),
    Capability(
        id="interpreter.invoke",
        summary=(
            "Start a session on a custom code interpreter and run code in it, which reads "
            "the interpreter's execution role's credentials."
        ),
        hop=HopKind.ASSUME,
        gains=Gains.TARGET_EXECUTION_ROLE,
        needs=(
            Requirement(_ac("StartCodeInterpreterSession")),
            Requirement(_ac("InvokeCodeInterpreter")),
        ),
        targets=(_CODE_INTERPRETER,),
        gates=(Gate.TARGET_HAS_EXECUTION_ROLE,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI05", "ASI03"),
        attack=("T1059", "T1552.005"),
        facts=(
            "iam.agentcore.code-interpreter",
            "iam.agentcore.operation-actions",
            "research.beyondtrust.existing-resource-permissions",
            "research.beyondtrust.role-optional",
            "research.mitigant.four-statements",
            "aws.mmds.credentials",
        ),
    ),
    Capability(
        id="browser.drive",
        summary=(
            "Start a session on a custom browser and drive it through the automation stream, "
            "which reaches the browser's execution role's credentials."
        ),
        hop=HopKind.ASSUME,
        gains=Gains.TARGET_EXECUTION_ROLE,
        needs=(
            Requirement(_ac("StartBrowserSession")),
            _any("ConnectBrowserAutomationStream"),
        ),
        targets=(_BROWSER,),
        gates=(Gate.TARGET_HAS_EXECUTION_ROLE,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI03",),
        attack=("T1552.005",),
        facts=(
            "iam.agentcore.browser-sessions",
            "research.beyondtrust.existing-resource-permissions",
            "research.beyondtrust.role-optional",
            "aws.mmds.credentials",
        ),
        caveats=(
            "ConnectBrowserAutomationStream lists no resource type in the service reference, "
            "so the catalog asks for it on *; AWS's example policy scopes it to browser ARNs. "
            "A session can also be driven through the InvokeBrowser API, whose permission "
            "is not published.",
        ),
    ),
    Capability(
        id="memory.read",
        summary="Read the conversations and the extracted records another agent keeps.",
        hop=HopKind.INFLUENCE,
        needs=(Requirement(_MEMORY_READ),),
        targets=(_MEMORY,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI06", "ASI03"),
        attack=("T1213",),
        facts=(
            "iam.agentcore.memory-actions",
            "research.unit42.wildcard-role",
            "research.mitigant.four-statements",
        ),
    ),
    Capability(
        id="memory.write",
        summary=(
            "Write, replace or delete what another agent remembers, so that the agent acts "
            "on content the caller planted."
        ),
        hop=HopKind.INFLUENCE,
        needs=(Requirement(_MEMORY_WRITE),),
        targets=(_MEMORY,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI06",),
        attack=("T1565.001",),
        facts=(
            "iam.agentcore.memory-actions",
            "iam.agentcore.memory-ingestion",
            "research.unit42.wildcard-role",
            "research.mitigant.four-statements",
        ),
        caveats=(
            "The service reference also lists UpdateMemoryRecordExpirySpecification for the "
            "two batch operations that create and update records; it is not asked for.",
        ),
    ),
    Capability(
        id="image.pull",
        summary="Pull another agent's container image, with its code and whatever is baked in.",
        hop=HopKind.INFLUENCE,
        needs=(
            Requirement(("ecr:BatchGetImage",)),
            Requirement(("ecr:GetDownloadUrlForLayer",)),
            Requirement(("ecr:GetAuthorizationToken",), On.ANY_RESOURCE),
        ),
        targets=(_REPOSITORY,),
        severity=Severity.MEDIUM,
        owasp_agentic=("ASI04", "ASI03"),
        attack=("T1530",),
        facts=(
            "iam.ecr.pull",
            "aws.execution-role.documented",
            "research.unit42.wildcard-role",
            "research.mitigant.four-statements",
        ),
    ),
    Capability(
        id="identity.mint_user_token",
        summary=(
            "Issue a workload access token for a user id the caller supplies, and so act "
            "as any user of the workload."
        ),
        hop=HopKind.INFLUENCE,
        needs=(Requirement(_ac("GetWorkloadAccessTokenForUserId")),),
        targets=(_WORKLOAD_IDENTITY,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI03",),
        attack=("T1606",),
        facts=("iam.agentcore.workload-tokens", "aws.execution-role.user-id-token"),
        caveats=(
            "The action is asked for on the workload identity and on its directory, as "
            "AWS's documented execution role grants it. The workload identity of a runtime "
            "is created with the runtime, so a template seldom declares it.",
        ),
    ),
    Capability(
        id="vault.read",
        summary="Read an API key, an OAuth token or a payment token stored in the token vault.",
        hop=HopKind.INFLUENCE,
        needs=(
            Requirement(_VAULT_READ),
            Requirement(_VAULT_READ, On.CALLER_WORKLOAD_IDENTITY, _CALLER_IDENTITY),
        ),
        targets=(_API_KEY_PROVIDER, _OAUTH2_PROVIDER, _PAYMENT_PROVIDER),
        severity=Severity.HIGH,
        owasp_agentic=("ASI03",),
        attack=("T1555.006",),
        facts=("iam.agentcore.vault",),
        caveats=(
            "The service reference lists four resource types for each action: the credential "
            "provider, the token vault, the workload identity and its directory. The catalog "
            "asks for all four, which may be more than the service checks.",
        ),
    ),
    Capability(
        id="gateway.invoke",
        summary="Call the tools of a gateway, with the credentials the gateway holds for them.",
        hop=HopKind.INFLUENCE,
        needs=(Requirement(_ac("InvokeGateway")),),
        targets=(_GATEWAY,),
        gates=(Gate.TARGET_USES_IAM_INBOUND_AUTH,),
        severity=Severity.MEDIUM,
        owasp_agentic=("ASI02", "ASI07"),
        attack=("T1078.004",),
        facts=(
            "iam.agentcore.gateway-invoke",
            "aws.policy.aws-iam-principal",
            "aws.gateway.role-shared-by-targets",
        ),
        caveats=(
            "A gateway with the authorizer NONE or AUTHENTICATE_ONLY needs no InvokeGateway "
            "permission at all; an anonymous gateway is an entry point of its own.",
        ),
    ),
    _control(
        "control.tamper",
        "Change another agent's runtime, a gateway and its targets, a resource policy, or "
        "the policies and the engine that authorize tool calls, or delete a memory.",
        Gate.TARGET_IS_NOT_OWN,
        Severity.HIGH,
        ("ASI03", "ASI10"),
    ),
    _control(
        "control.self_modify",
        "Change the agent's own runtime, gateway, resource policy or policies, which lets a "
        "hijacked agent keep its foothold and remove the controls around it.",
        Gate.TARGET_IS_OWN,
        Severity.MEDIUM,
        ("ASI10",),
    ),
    _pass_role("runtime", "a runtime", _NEW_RUNTIME_STEPS),
    _pass_role(
        "harness",
        "a harness",
        (
            _any("CreateHarness"),
            *_NEW_RUNTIME_STEPS[:-1],
            _new((f"{_AC}:runtime",), "GetAgentRuntime"),
            _NEW_RUNTIME_STEPS[-1],
        ),
        (
            "The command is asked for on the runtime the new harness runs on, which the "
            "caller finds with GetAgentRuntime.",
        ),
    ),
    _pass_role(
        "code_interpreter",
        "a code interpreter",
        (
            _any("CreateCodeInterpreter"),
            _new((f"{_AC}:code-interpreter-custom",), "StartCodeInterpreterSession"),
            _new((f"{_AC}:code-interpreter-custom",), "InvokeCodeInterpreter"),
        ),
    ),
    _pass_role(
        "browser",
        "a custom browser",
        (
            _any("CreateBrowser"),
            _new((f"{_AC}:browser-custom",), "StartBrowserSession"),
            _any("ConnectBrowserAutomationStream"),
        ),
    ),
    Capability(
        id="sts.assume",
        summary="Assume another role of the account directly.",
        hop=HopKind.ASSUME,
        gains=Gains.TARGET_ROLE,
        needs=(Requirement(("sts:AssumeRole",)),),
        targets=(_ROLE_TO_ASSUME,),
        gates=(Gate.TARGET_ROLE_TRUSTS_CALLER,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI03",),
        attack=("T1548.005",),
        facts=("iam.escalation-actions",),
    ),
    Capability(
        id="lambda.modify",
        summary=(
            "Replace the code of a Lambda function, which then runs the caller's code as "
            "the function's role, and as a gateway tool when the function is a target."
        ),
        hop=HopKind.ASSUME,
        gains=Gains.TARGET_EXECUTION_ROLE,
        needs=(Requirement(("lambda:UpdateFunctionCode",)),),
        targets=(_LAMBDA,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI04", "ASI03"),
        attack=("T1648",),
        facts=("iam.escalation-actions", "research.xm.vector-permissions"),
        caveats=(
            "lambda:UpdateFunctionConfiguration can also change what a function runs; only "
            "UpdateFunctionCode, the action the cited write-up names, is counted.",
        ),
    ),
    Capability(
        id="secrets.read",
        summary="Read the value of a secret in Secrets Manager.",
        hop=HopKind.INFLUENCE,
        needs=(Requirement(("secretsmanager:GetSecretValue",)),),
        targets=(_SECRET,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI03",),
        attack=("T1555.006",),
        facts=("iam.escalation-actions", "research.zenity.default-role-hardened"),
        caveats=(
            "A secret encrypted with a customer managed key also needs kms:Decrypt on the "
            "key, which the catalog does not ask for.",
        ),
    ),
    Capability(
        id="data.read",
        summary="Read objects of an S3 bucket or items of a DynamoDB table.",
        hop=HopKind.INFLUENCE,
        needs=(
            Requirement(
                (
                    "s3:GetObject",
                    "dynamodb:GetItem",
                    "dynamodb:BatchGetItem",
                    "dynamodb:Query",
                    "dynamodb:Scan",
                )
            ),
        ),
        targets=(_BUCKET_OBJECTS, _TABLE),
        severity=Severity.MEDIUM,
        owasp_agentic=("ASI03",),
        attack=("T1530",),
        facts=("iam.escalation-actions",),
        caveats=(
            "For S3 the action is asked for on the objects of the bucket, not on the bucket "
            "ARN; data encrypted with a customer managed key also needs kms:Decrypt.",
        ),
    ),
    Capability(
        id="data.write",
        summary="Write or delete objects of an S3 bucket or items of a DynamoDB table.",
        hop=HopKind.INFLUENCE,
        needs=(
            Requirement(
                (
                    "s3:PutObject",
                    "s3:DeleteObject",
                    "dynamodb:PutItem",
                    "dynamodb:UpdateItem",
                    "dynamodb:DeleteItem",
                    "dynamodb:BatchWriteItem",
                )
            ),
        ),
        targets=(_BUCKET_OBJECTS, _TABLE),
        severity=Severity.MEDIUM,
        owasp_agentic=("ASI03",),
        attack=("T1565.001",),
        facts=("iam.escalation-actions",),
        caveats=("For S3 the action is asked for on the objects of the bucket.",),
    ),
    Capability(
        id="payments.process",
        summary="Process a payment through a payment manager.",
        hop=HopKind.INFLUENCE,
        needs=(Requirement(_ac("ProcessPayment")),),
        targets=(_PAYMENT_MANAGER,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI02",),
        attack=("T1657",),
        facts=("iam.agentcore.payments-and-harness",),
        caveats=(
            "Provider 6.73.0 documents no Terraform resource for a payment manager, so the "
            "target is seen in CloudFormation only.",
        ),
    ),
)
"""Every capability, in the order the analysis reports them."""

_BY_ID: Mapping[str, Capability] = MappingProxyType({item.id: item for item in CAPABILITIES})


def capability(capability_id: str) -> Capability:
    """The capability with this id. Raises ``KeyError`` when the catalog has none."""
    return _BY_ID[capability_id]


def all_actions() -> tuple[str, ...]:
    """Every IAM action the catalog names, sorted, for ``validators.check_iam_actions``."""
    return tuple(sorted({action for item in CAPABILITIES for action in item.actions}))


def capabilities_naming(action: str) -> tuple[Capability, ...]:
    """The capabilities that name an action, compared as IAM does, without regard to case."""
    wanted = action.lower()
    return tuple(
        item for item in CAPABILITIES if any(named.lower() == wanted for named in item.actions)
    )


def citations() -> tuple[Citation, ...]:
    """The registry facts each capability cites, for ``validators.check_citations``."""
    return tuple(Citation(item.id, item.facts, item.either) for item in CAPABILITIES)


# ---------------------------------------------------------------------------
# Self-check
# ---------------------------------------------------------------------------


def _applies_to(action: str) -> tuple[str, ...] | None:
    """The resource types an action applies to, as ``service:name``; None when unknown."""
    entry = snapshots.iam_action(action)
    if entry is None:
        return None
    return tuple(f"{entry.service}:{name}" for name in entry.resource_types)


def _requirement_problems(item: Capability, requirement: Requirement) -> list[str]:
    problems: list[str] = []
    where = f"{item.id}: {' or '.join(requirement.any_of)}"
    if not requirement.any_of:
        return [f"{item.id}: a requirement names no action"]
    scopes: dict[str, tuple[str, ...]] = {}
    for action in requirement.any_of:
        applies = _applies_to(action)
        if applies is None:
            problems.append(f"{item.id}: {action} is not in the vendored service reference")
        else:
            scopes[action] = applies
    stray = sorted(set(requirement.with_pass_role) - set(requirement.any_of))
    if stray:
        problems.append(f"{where}: with_pass_role names {', '.join(stray)}, not among its actions")
    for action in requirement.with_pass_role:
        service, _, name = action.partition(":")
        operation = snapshots.iam_operation(service, name)
        if operation is None or PASS_ROLE not in operation.action_names:
            problems.append(f"{where}: the reference lists no iam:PassRole for {action}")
    needs_types = requirement.on in (On.NEW_RESOURCE, On.CALLER_WORKLOAD_IDENTITY)
    if needs_types != bool(requirement.resource_types):
        problems.append(f"{where}: resource types go with a new resource or the caller's identity")
    if requirement.on is On.ANY_RESOURCE:
        for action, applies in scopes.items():
            if applies:
                problems.append(f"{where}: {action} takes a resource type, so it is not on *")
    elif requirement.on is On.TARGET:
        for target in item.targets:
            fitting = [a for a, applies in scopes.items() if target.resource_type in applies]
            if not fitting and not target.caveat:
                problems.append(f"{where}: no action applies to {target.resource_type}")
            for action in fitting:
                for extra in target.also:
                    if extra not in scopes[action]:
                        problems.append(f"{where}: {action} does not apply to {extra}")
    else:
        for action, applies in scopes.items():
            for wanted in requirement.resource_types:
                if wanted not in applies:
                    problems.append(f"{where}: {action} does not apply to {wanted}")
    return problems


def _target_problems(item: Capability, target: Target) -> list[str]:
    problems: list[str] = []
    where = f"{item.id}: target {target.resource_type}"
    if not target.arn_formats:
        problems.append(f"{where}: the vendored service reference has no such resource type")
    for extra in target.also:
        service, _, name = extra.partition(":")
        if snapshots.iam_resource_type(service, name) is None:
            problems.append(f"{where}: also names {extra}, which the reference does not have")
    cloudformation, terraform = target.declared_as
    if target.kind is not None and (target.cloudformation_type or target.terraform_type):
        problems.append(f"{where}: a target with a kind takes its types from the model")
    if target.kind is Kind.OTHER:
        problems.append(f"{where}: other is not a kind a target can have")
    if not cloudformation and not terraform:
        problems.append(f"{where}: names no type that declares it")
    if cloudformation and not snapshots.has_resource_type(cloudformation):
        problems.append(f"{where}: the schema of {cloudformation} is not vendored")
    return problems


def check_catalog() -> list[str]:
    """Problems with the catalog; an empty list means it agrees with the vendored data.

    For every capability: its id and its mappings are well formed; an ``assume`` hop
    says which role it gains and an ``influence`` hop gains none; every action exists in
    the vendored service reference and applies to the resource types it is asked for on
    (a target with a ``caveat`` is the stated exception); an action asked for on ``*``
    takes no resource type; ``with_pass_role`` is backed by the operation's entry in the
    reference; every target is a resource type of the reference; and every gate fits the
    targets. Citations are checked by ``validators.check_citations`` with ``citations``.
    """
    problems: list[str] = []
    ids = [item.id for item in CAPABILITIES]
    for duplicate in sorted({i for i in ids if ids.count(i) > 1}):
        problems.append(f"the capability {duplicate} is in the catalog twice")
    for item in CAPABILITIES:
        if not _ID_RE.fullmatch(item.id):
            problems.append(f"{item.id!r} is not a capability id such as runtime.exec")
        if not item.summary.strip() or not item.needs or not item.targets or not item.facts:
            problems.append(f"{item.id}: needs a summary, actions, targets and facts")
        if (item.hop is HopKind.ASSUME) != (item.gains is not None):
            problems.append(f"{item.id}: an assume hop, and only an assume hop, gains a role")
        for owasp in item.owasp_agentic:
            if not _ASI_RE.fullmatch(owasp):
                problems.append(f"{item.id}: {owasp} is not an OWASP Agentic id")
        if not item.owasp_agentic or not item.attack:
            problems.append(f"{item.id}: needs an OWASP Agentic id and an ATT&CK id")
        for technique in item.attack:
            if technique not in TECHNIQUE_DB:
                problems.append(f"{item.id}: {technique} is not in threatcode.engine.mitre")
        kinds = {target.kind for target in item.targets}
        for gate in item.gates:
            if gate not in GATES:
                problems.append(f"{item.id}: the gate {gate} is not described")
        if Gate.TARGET_HAS_EXECUTION_ROLE in item.gates and not kinds <= set(OPTIONAL_ROLE_KINDS):
            problems.append(f"{item.id}: only a code interpreter or a browser may lack a role")
        if Gate.TARGET_USES_IAM_INBOUND_AUTH in item.gates and not kinds <= {
            Kind.RUNTIME,
            Kind.HARNESS,
            Kind.GATEWAY,
        }:
            problems.append(f"{item.id}: only a runtime, a harness or a gateway has inbound auth")
        if {Gate.TARGET_IS_OWN, Gate.TARGET_IS_NOT_OWN} <= set(item.gates):
            problems.append(f"{item.id}: a target cannot be own and not own")
        for requirement in item.needs:
            problems.extend(_requirement_problems(item, requirement))
        for target in item.targets:
            problems.extend(_target_problems(item, target))
    return problems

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
  transitive; ``influence`` when it drives or changes another agent or the
  controls around one; ``access`` for a terminal read or write of a resource;
- ``gates``: what must hold of the target, or of the pair, for the hop to
  exist, and how each is decided (``GATES``);
- severity, OWASP Agentic and ATT&CK ids, the registry facts it rests on, and
  its ``provenance``.

Every capability is ``docs-derived`` until the live lab has performed it: the
action sets come from AWS's service reference, AWS's documentation and the
published write-ups. Five have been performed (``Provenance.LIVE_PROVEN``):
``runtime.invoke``, ``image.pull``, ``interpreter.invoke``, ``runtime.exec`` and
the family member ``iam.pass_role_create.code_interpreter``. The tag means that the
lab performed the capability at least once against a real account, that its attack
call was allowed for an agent's execution role on the lab's vulnerable stack and
denied on the fixed one, and nothing more: not every alternative action of the
capability, not every gate, and not the caveats, which stay listed. It holds for one
account, one Region and one day (run r2e, 2026-12-16). The other capabilities, the
other three members of the pass-role family included, are still ``docs-derived``.
Where the lab performed only part of an entry, the tag covers that part. It called
``InvokeAgentRuntime``, ``InvokeAgentRuntimeCommand``, ``ecr:BatchGetImage`` and
``ecr:GetDownloadUrlForLayer`` (not ``ecr:GetAuthorizationToken``), and it started a
session and ran code on a code interpreter, once on the lab's own and once on one it
created with a passed role. On the vulnerable stack both agents share one role, so for
``runtime.invoke`` and ``runtime.exec`` a run could not tell a gained role from the caller's
own (``runtime.exec`` printed an identity and read no credentials); inside a code
interpreter session the identity printed was the interpreter's role, and in the pass-role
proof the passed role, and neither is the agents' role. The gates were not varied.

What the sources leave open
    Where the sources do not settle whether a grant is enough, the catalog
    does not pick a side. It names the open point as an ``Assumed`` and the
    reach that rests on it is conditional: never definite, and never absent.
    There are three such points. An action for which the service reference
    lists no resource type (``Requirement.unlisted``): a statement on ``*``
    grants it for certain, a statement on an ARN grants it only if the service
    authorizes the action on that ARN. A target the service reference does not
    list for the capability's actions (``Target.assumed``). And an update that
    always names a role, asked for without ``iam:PassRole``
    (``Requirement.without_pass_role``). Everything else the sources leave open
    is said under ``caveats``.

Ids
    A capability id is unique. Capabilities that are one thing done four ways
    share a ``family``: the four ``iam.pass_role_create.*`` members are the
    family ``iam.pass_role_create``, and a consumer may name either (``resolve``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import Enum
from types import MappingProxyType
from typing import Final

from threatcode.agentcore import facts, snapshots, tc_facts
from threatcode.agentcore.model import (
    AGENTCORE_SERVICE_PRINCIPAL,
    IAM_ROLE_CLOUDFORMATION_TYPE,
    IAM_ROLE_TERRAFORM_TYPE,
    OPTIONAL_ROLE_KINDS,
    FactValue,
    Kind,
    resource_type,
)
from threatcode.agentcore.validators import Citation
from threatcode.engine.mitre import TECHNIQUE_DB
from threatcode.models.threat import Severity

_ID_RE = re.compile(r"[a-z][a-z_]*(?:\.[a-z][a-z_]*)+")
_ASI_RE = re.compile(r"ASI(0[1-9]|10)")
_AC = "bedrock-agentcore"
PASS_ROLE = "iam:PassRole"  # noqa: S105 - an IAM action, not a credential


def _ac(*names: str) -> tuple[str, ...]:
    return tuple(f"{_AC}:{name}" for name in names)


class HopKind(str, Enum):
    """What a hop gives the caller. The values are those of
    ``threatcode.models.threat.HopKind``."""

    ASSUME = "assume"
    """The caller gains another role; what that role reaches is reached too."""
    INFLUENCE = "influence"
    """The caller drives or changes another agent, or the controls around one, and gains
    no role: it invokes it, calls its tools, plants what it remembers, rewrites its
    configuration."""
    ACCESS = "access"
    """A terminal read or write of a resource with the role in hand: its data, its image,
    a secret, a token."""


class Gains(str, Enum):
    """Which role an ``assume`` hop gives the caller."""

    TARGET_EXECUTION_ROLE = "target-execution-role"
    """The role the target runs as: code the caller runs inside it reads the credentials."""
    TARGET_ROLE = "target-role"
    """The target is the role: the caller assumes it, or passes it to a resource it runs."""


class Provenance(str, Enum):
    LIVE_PROVEN = "live-proven"
    """Performed at least once against a real account by this project's lab: the attack
    call was allowed for an agent's execution role on the lab's vulnerable stack and
    denied on the fixed one. It says nothing more: not every alternative action, not
    every gate, not the caveats, which stay listed, and it holds for one account, one
    Region and one day."""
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
    """The action acts on no resource of its own, the service reference lists no resource
    type for it, and nothing AWS publishes scopes it. By IAM's rule (fact
    ``iam.actions.no-resource-type``) only a statement on ``*`` grants it: on any other
    resource the statement's effect does not apply."""


@dataclass(frozen=True)
class Assumed:
    """Something no source settles, which a reach may rest on.

    A reach that needs it is conditional and names it; it is never definite and never
    absent. ``id`` is stable and goes into a report as the subject of the assumption,
    ``text`` is one sentence that says what is taken to be true, ``facts`` are the
    verified registry facts that state what is known on either side, and ``either`` the
    unresolved facts that record the question itself: a conditional answer holds
    whichever of their answers is right.
    """

    id: str
    text: str
    facts: tuple[str, ...]
    either: tuple[str, ...] = ()


SCOPED_GRANT_OF_UNLISTED_ACTION = Assumed(
    "unlisted-action-scoped-grant",
    "The service authorizes the action on the ARN the statement names. The service "
    "reference lists no resource type for the action, which by IAM's rule leaves only "
    "a statement on *; AWS's own policies grant the same action on ARNs.",
    ("iam.actions.no-resource-type", "aws.policies.scope-unlisted-actions"),
    either=("iam.agentcore.unlisted-action-scoped-grant",),
)
"""See ``Requirement.unlisted``."""

COMMAND_ON_HARNESS_ARN = Assumed(
    "command-on-harness-arn",
    "A command is authorized against the ARN of the harness. The service reference "
    "lists the command actions for a runtime and its endpoint only; one write-up "
    "reports that the harness ARN is accepted.",
    ("research.beyondtrust.existing-resource-permissions", "iam.agentcore.runtime-exec"),
)
"""See ``Target.assumed``."""

UPDATE_WITHOUT_PASS_ROLE = Assumed(
    "update-without-pass-role",
    "The update is accepted without iam:PassRole on the role it names. The request "
    "always carries a role ARN and the service reference lists iam:PassRole for the "
    "operation; AWS's page on enforcement modes speaks of the update permission alone.",
    ("aws.policy.update-gateway-disables", "iam.agentcore.operation-actions"),
)
"""See ``Requirement.without_pass_role``."""


class AskedOn(str, Enum):
    """Where a second permission is asked for, beside the action that needs it."""

    THE_TARGET = "the-target"
    """On the places the action is asked on: the further action applies to a resource
    type the action applies to as well, or its service is not vendored, so nothing says
    that it applies elsewhere."""
    ANY_RESOURCE = "any-resource"
    """On ``*``: the service reference lists no resource type for the further action, so
    by IAM's rule (fact ``iam.actions.no-resource-type``) only a statement on ``*``
    grants it."""
    ITS_OWN_TYPE = "its-own-type"
    """On a resource of the further action's own resource type that the input does not
    name (``FurtherAction.resource_type``): which one the request names is not known."""


class FurtherKind(str, Enum):
    """How the catalog accounts for a further action of a counted action."""

    SECOND = "second"
    """A second permission: the role has to hold it as well, handled as ``iam:PassRole``
    beside an update that names a role (``Requirement.with_pass_role``). No source read
    shows that some requests do without it."""
    EXCEPTION = "exception"
    """Needed by some requests only, by a recorded fact: not asked for, and named in the
    caveats of the capabilities that count the action."""
    DENY_ONLY = "deny-only"
    """Not needed, by a recorded fact, but an explicit Deny of it still makes the counted
    action fail: only whether a Deny of it applies is asked (``FurtherAction.denied``)."""


class DenyStops(str, Enum):
    """For a deny-only further action: which requests a Deny of it is known to stop."""

    EVERY = "every"
    """Every request of the counted action it applies to."""
    UNVERSIONED_OBJECTS = "unversioned-objects"
    """A delete of an object in a bucket that has never been versioned: AWS's sentence
    is about unversioned objects. No input shows that a bucket has never been
    versioned, so a Deny that applies makes the action conditional, under
    ``FurtherAction.versioned``, and never takes it away."""


@dataclass(frozen=True)
class FurtherAction:
    """An action the service reference lists for the operation of a counted action.

    ``action`` is the counted action, ``further`` the other action the reference lists
    for the API operation of the same name, and ``kind`` how it is accounted for. A
    second permission counts for certain only where the role holds ``further`` for
    certain, ``asked_on`` saying where, and otherwise conditionally, under ``without``.
    An exception and a deny-only entry rest on the registry fact ``fact``, and
    ``caveat`` is the sentence the finding's caveats carry about it. A deny-only entry
    is asked of the counted action's own places: where a Deny of ``further`` applies
    for certain the action gives nothing, where one may apply it counts conditionally,
    under ``denied`` and the Deny it names, and where none does it counts as it is.
    """

    action: str
    further: str
    asked_on: AskedOn = AskedOn.THE_TARGET
    resource_type: str = ""
    """For ``ITS_OWN_TYPE``: the IAM resource type, as ``service:name``."""
    kind: FurtherKind = FurtherKind.SECOND
    fact: str = ""
    caveat: str = ""
    stops: DenyStops = DenyStops.EVERY
    """For a deny-only entry: which requests a Deny of ``further`` is known to stop."""

    @property
    def second(self) -> bool:
        """Whether the role has to hold ``further`` as well: no fact says otherwise."""
        return self.kind is FurtherKind.SECOND

    @property
    def without(self) -> Assumed:
        """The open point a call rests on where the role does not hold ``further`` for sure."""
        return _WITHOUT[self.further]

    @property
    def denied(self) -> Assumed:
        """For a deny-only entry: the open point a call rests on where a Deny of ``further``
        may apply."""
        return _DENIED[self.further]

    @property
    def versioned(self) -> Assumed:
        """For a deny-only entry that stops ``UNVERSIONED_OBJECTS``: the open point a call
        rests on where a Deny of ``further`` applies: the bucket may be versioned."""
        return _VERSIONED[self.further]


def _second(
    action: str, *further: str, on: AskedOn = AskedOn.THE_TARGET, type_: str = ""
) -> tuple[FurtherAction, ...]:
    return tuple(FurtherAction(action, item, on, type_) for item in further)


def _some(action: str, fact: str, caveat: str, *further: str) -> tuple[FurtherAction, ...]:
    return tuple(
        FurtherAction(action, item, kind=FurtherKind.EXCEPTION, fact=fact, caveat=caveat)
        for item in further
    )


def _deny_only(
    action: str, fact: str, caveat: str, *further: str, stops: DenyStops = DenyStops.EVERY
) -> tuple[FurtherAction, ...]:
    return tuple(
        FurtherAction(
            action, item, kind=FurtherKind.DENY_ONLY, fact=fact, caveat=caveat, stops=stops
        )
        for item in further
    )


_OPERATIONS = "iam.agentcore.operation-actions"
_FOR_USER = "iam.agentcore.invoke-for-user"
_EXPIRY = "iam.agentcore.record-expiry"
_HARNESS_MEMORY = "iam.agentcore.harness-managed-memory"
_SESSION_TAGS = "iam.sts.session-tags"
_SET_CONTEXT = "iam.sts.set-context"
_SOURCE_IDENTITY = "iam.sts.source-identity"
_S3_GET = "iam.s3.get-object-permissions"
_S3_PUT = "iam.s3.put-object-permissions"
_S3_DELETE = "iam.s3.delete-object-permissions"
_OBJECT_LAMBDA = "iam.s3-object-lambda.access-points"
_REPLICATION = "iam.dynamodb.replication-permissions"
_ECR_CACHE = "iam.ecr.pull-through-cache"
_ECR_TAGS = "iam.ecr.creation-template-tags"

_FOR_USER_CAVEAT = (
    f"The service reference also lists {_AC}:InvokeAgentRuntimeForUser for "
    "InvokeAgentRuntime; it is not asked for, because only a call that carries the "
    f"X-Amzn-Bedrock-AgentCore-Runtime-User-Id header needs it (fact {_FOR_USER})."
)
_EXPIRY_CAVEAT = (
    f"The service reference also lists {_AC}:UpdateMemoryRecordExpirySpecification for "
    "BatchCreateMemoryRecords and BatchUpdateMemoryRecords; it is not asked for, because "
    f"only a request that sets or removes a record expiry needs it (fact {_EXPIRY})."
)
_SESSION_TAGS_CAVEAT = (
    "The service reference also lists sts:TagSession for AssumeRole; it is not asked of "
    "the trust policy, because only a request that passes session tags needs it. A "
    "session that already carries transitive session tags passes them on to the role it "
    "assumes; whether that role's trust policy then has to allow sts:TagSession is not "
    "said in the pages read, and whether the agent's session carries any is not in the "
    f"input (fact {_SESSION_TAGS})."
)
_SET_CONTEXT_CAVEAT = (
    "The service reference also lists sts:SetContext for AssumeRole; it is not asked of "
    "the trust policy, because only a request that sets context keys from a context "
    f"assertion needs it (fact {_SET_CONTEXT})."
)
_SOURCE_IDENTITY_CAVEAT = (
    "The service reference also lists sts:SetSourceIdentity for AssumeRole; it is not "
    "asked of the trust policy, because only a request that specifies a source identity "
    "needs it. A session that already carries a source identity passes it on to the role "
    "it assumes, which then has to allow sts:SetSourceIdentity as well; AWS's sentence on "
    "role chaining does not name that state, and that only such a session needs it is "
    "this project's reading. Whether the agent's session carries one is not in the input "
    f"(fact {_SOURCE_IDENTITY})."
)
_S3_GET_CAVEAT = (
    "The service reference also lists s3:GetObjectVersion, s3:GetObjectTagging, "
    "s3:GetObjectLegalHold and s3:GetObjectRetention for GetObject; they are not asked "
    "for, because a read of the current version needs s3:GetObject alone and they are "
    "needed only to read a given version, the tag-set or the Object Lock status (fact "
    f"{_S3_GET})."
)
_S3_PUT_CAVEAT = (
    "The service reference also lists s3:PutObjectAcl, s3:PutObjectTagging, "
    "s3:PutObjectRetention and s3:PutObjectLegalHold for PutObject; they are not asked "
    "for, because only a request that sets the object's ACL, its tags, an Object Lock "
    f"retention configuration or an Object Lock legal hold needs them (fact {_S3_PUT})."
)
_S3_DELETE_CAVEAT = (
    "The service reference also lists s3:BypassGovernanceRetention for DeleteObject; it "
    "is not asked for, because only a delete that bypasses governance mode of Object "
    f"Lock needs it (fact {_S3_DELETE})."
)
_S3_DELETE_VERSION_CAVEAT = (
    "The service reference also lists s3:DeleteObjectVersion for DeleteObject; the role "
    "is not asked to hold it, because a delete that names no version needs "
    "s3:DeleteObject alone, but a Deny of it is asked of the role's policies, its "
    "permissions boundary and the bucket policy, because an explicit Deny of it makes "
    "deletes of unversioned objects fail; as no input shows that a bucket has never "
    f"been versioned, such a Deny makes the delete conditional (fact {_S3_DELETE})."
)
_OBJECT_LAMBDA_CAVEAT = (
    "The service reference also lists the s3-object-lambda action of the same name for "
    "GetObject, PutObject and DeleteObject; it is not asked for, because only a request "
    f"through an Object Lambda Access Point needs it (fact {_OBJECT_LAMBDA})."
)
_REPLICATION_CAVEAT = (
    "The service reference also lists dynamodb:ReadDataForReplication for GetItem and "
    "Scan and dynamodb:WriteDataForReplication for PutItem and DeleteItem; they are not "
    "asked for, because AWS's example policies for reading and writing items allow "
    "neither and AWS names them as the permissions of DynamoDB's replication service "
    f"principal for a multi-account global table (fact {_REPLICATION})."
)
_ECR_CACHE_CAVEAT = (
    "The service reference also lists ecr:BatchImportUpstreamImage for BatchGetImage and "
    "GetDownloadUrlForLayer, and ecr:CreateRepository for BatchGetImage; they are not "
    "asked for, because only a pull through a pull through cache rule needs them, and "
    "ecr:CreateRepository only while the repository for the cached images does not exist "
    f"(fact {_ECR_CACHE})."
)
_ECR_TAGS_CAVEAT = (
    "The service reference also lists ecr:TagResource for BatchGetImage; it is not asked "
    "for, because AWS's pull-only managed policy does not allow it and the tags of a "
    "repository that a pull through cache creates are applied with the repository "
    f"creation role Amazon ECR assumes (fact {_ECR_TAGS})."
)

# The resource type each create operation makes: what its TagResource is asked on
_CREATED_TYPES = (
    ("CreateAgentRuntime", "runtime"),
    ("CreateAgentRuntimeEndpoint", "runtime-endpoint"),
    ("CreateWorkloadIdentity", "workload-identity"),
    ("CreateHarness", "harness"),
    ("CreateCodeInterpreter", "code-interpreter-custom"),
    ("CreateBrowser", "browser-custom"),
)

FURTHER_ACTIONS: tuple[FurtherAction, ...] = (
    # Second permissions: no sentence of AWS's documentation read shows that only some
    # requests need them (docs/agentcore.md, "Known limits")
    *(
        item
        for written in ("UpdateAgentRuntime", "CreateAgentRuntime")
        for item in _second(
            f"{_AC}:{written}",
            f"{_AC}:PassCapacityProvider",
            on=AskedOn.ITS_OWN_TYPE,
            type_=f"{_AC}:capacity-provider",
        )
    ),
    *_second(f"{_AC}:UpdateGateway", f"{_AC}:CreateGateway", on=AskedOn.ANY_RESOURCE),
    *_second(f"{_AC}:CreateGatewayTarget", f"{_AC}:SynchronizeGatewayTargets"),
    *_second(f"{_AC}:UpdateGatewayTarget", f"{_AC}:SynchronizeGatewayTargets"),
    # A request that omits the memory configuration provisions a managed memory (fact
    # iam.agentcore.harness-managed-memory)
    *_second(f"{_AC}:CreateHarness", f"{_AC}:CreateMemory", on=AskedOn.ANY_RESOURCE),
    *_second(
        f"{_AC}:CreateHarness", f"{_AC}:GetMemory", on=AskedOn.ITS_OWN_TYPE, type_=f"{_AC}:memory"
    ),
    # The create operations: no page read says which of their requests need TagResource
    *(
        item
        for created, type_ in _CREATED_TYPES
        for item in _second(
            f"{_AC}:{created}",
            f"{_AC}:TagResource",
            on=AskedOn.ITS_OWN_TYPE,
            type_=f"{_AC}:{type_}",
        )
    ),
    # Not needed by a delete that names no version, but an explicit Deny of it fails
    # deletes of unversioned objects (fact iam.s3.delete-object-permissions)
    *_deny_only(
        "s3:DeleteObject",
        _S3_DELETE,
        _S3_DELETE_VERSION_CAVEAT,
        "s3:DeleteObjectVersion",
        stops=DenyStops.UNVERSIONED_OBJECTS,
    ),
    # Needed for some requests only, by a recorded fact (the fact names the operation in
    # an iam-operation check, and its evidence quotes AWS's documentation)
    *_some(
        f"{_AC}:InvokeAgentRuntime", _FOR_USER, _FOR_USER_CAVEAT, f"{_AC}:InvokeAgentRuntimeForUser"
    ),
    *(
        item
        for written in ("BatchCreateMemoryRecords", "BatchUpdateMemoryRecords")
        for item in _some(
            f"{_AC}:{written}",
            _EXPIRY,
            _EXPIRY_CAVEAT,
            f"{_AC}:UpdateMemoryRecordExpirySpecification",
        )
    ),
    *_some("sts:AssumeRole", _SESSION_TAGS, _SESSION_TAGS_CAVEAT, "sts:TagSession"),
    *_some("sts:AssumeRole", _SET_CONTEXT, _SET_CONTEXT_CAVEAT, "sts:SetContext"),
    *_some("sts:AssumeRole", _SOURCE_IDENTITY, _SOURCE_IDENTITY_CAVEAT, "sts:SetSourceIdentity"),
    *_some(
        "s3:GetObject",
        _S3_GET,
        _S3_GET_CAVEAT,
        "s3:GetObjectLegalHold",
        "s3:GetObjectRetention",
        "s3:GetObjectTagging",
        "s3:GetObjectVersion",
    ),
    *_some(
        "s3:PutObject",
        _S3_PUT,
        _S3_PUT_CAVEAT,
        "s3:PutObjectAcl",
        "s3:PutObjectLegalHold",
        "s3:PutObjectRetention",
        "s3:PutObjectTagging",
    ),
    *_some("s3:DeleteObject", _S3_DELETE, _S3_DELETE_CAVEAT, "s3:BypassGovernanceRetention"),
    *(
        item
        for name in ("GetObject", "PutObject", "DeleteObject")
        for item in _some(
            f"s3:{name}", _OBJECT_LAMBDA, _OBJECT_LAMBDA_CAVEAT, f"s3-object-lambda:{name}"
        )
    ),
    *(
        item
        for read in ("GetItem", "Scan")
        for item in _some(
            f"dynamodb:{read}",
            _REPLICATION,
            _REPLICATION_CAVEAT,
            "dynamodb:ReadDataForReplication",
        )
    ),
    *(
        item
        for written in ("PutItem", "DeleteItem")
        for item in _some(
            f"dynamodb:{written}",
            _REPLICATION,
            _REPLICATION_CAVEAT,
            "dynamodb:WriteDataForReplication",
        )
    ),
    *_some(
        "ecr:BatchGetImage",
        _ECR_CACHE,
        _ECR_CACHE_CAVEAT,
        "ecr:BatchImportUpstreamImage",
        "ecr:CreateRepository",
    ),
    *_some("ecr:BatchGetImage", _ECR_TAGS, _ECR_TAGS_CAVEAT, "ecr:TagResource"),
    *_some(
        "ecr:GetDownloadUrlForLayer", _ECR_CACHE, _ECR_CACHE_CAVEAT, "ecr:BatchImportUpstreamImage"
    ),
)
"""For every action a capability counts, each further action the vendored service
reference lists for its operation that the capability does not ask for itself
(``check_catalog`` holds the table to the reference): a second permission, an action a
recorded fact shows to be needed for some requests only, or one a recorded fact shows
to be needed by none whose Deny still stops the action (``FurtherKind``)."""


_HARNESS_MEMORY_BECAUSE = (
    "AWS's documentation says that a CreateHarness request that omits the memory "
    "configuration makes the service provision a managed memory."
)

_WITHOUT_BECAUSE: Mapping[str, tuple[str, str]] = MappingProxyType(
    {
        f"{_AC}:CreateMemory": (_HARNESS_MEMORY_BECAUSE, _HARNESS_MEMORY),
        f"{_AC}:GetMemory": (_HARNESS_MEMORY_BECAUSE, _HARNESS_MEMORY),
    }
)
"""For a second permission that AWS's documentation does speak of: why it is asked for
all the same, and the fact that records it."""


def _without(further: str, actions: tuple[str, ...]) -> Assumed:
    listed = " and ".join(sorted(dict.fromkeys(name.partition(":")[2] for name in actions)))
    said = _WITHOUT_BECAUSE.get(further)
    because = (
        f". {said[0]}" if said else ", and no source read shows that only some requests need it."
    )
    return Assumed(
        f"call-without-{further.replace(':', '-').lower()}",
        f"The call is accepted without {further}. The service reference lists {further} "
        f"for the operation {listed} as well{because}",
        (_OPERATIONS, said[1]) if said else (_OPERATIONS,),
    )


_WITHOUT: Mapping[str, Assumed] = MappingProxyType(
    {
        further: _without(
            further,
            tuple(
                item.action for item in FURTHER_ACTIONS if item.second and item.further == further
            ),
        )
        for further in dict.fromkeys(item.further for item in FURTHER_ACTIONS if item.second)
    }
)
_DENIED_BECAUSE: Mapping[str, str] = MappingProxyType(
    {
        "s3:DeleteObjectVersion": (
            "AWS's documentation says a delete that names no version needs s3:DeleteObject "
            "alone, and that an explicit Deny of s3:DeleteObjectVersion in a bucket policy "
            "makes deletes of unversioned objects fail."
        ),
    }
)
"""For each deny-only further action: what AWS's documentation says of it."""


def _denied(item: FurtherAction) -> Assumed:
    listed = " and ".join(
        sorted(
            dict.fromkeys(
                entry.action.partition(":")[2]
                for entry in FURTHER_ACTIONS
                if entry.kind is FurtherKind.DENY_ONLY and entry.further == item.further
            )
        )
    )
    return Assumed(
        f"no-deny-of-{item.further.replace(':', '-').lower()}",
        f"No explicit Deny of {item.further} applies to the call. The service reference "
        f"lists {item.further} for the operation {listed} as well. "
        f"{_DENIED_BECAUSE.get(item.further, '')}".rstrip(),
        (item.fact,),
    )


_DENIED: Mapping[str, Assumed] = MappingProxyType(
    {item.further: _denied(item) for item in FURTHER_ACTIONS if item.kind is FurtherKind.DENY_ONLY}
)
_VERSIONED: Mapping[str, Assumed] = MappingProxyType(
    {
        item.further: Assumed(
            f"versioned-bucket-{item.further.replace(':', '-').lower()}",
            f"A Deny of {item.further} that applies does not stop the call. AWS's "
            f"documentation says that an explicit Deny of {item.further} in a bucket policy "
            "makes deletes of unversioned objects fail, and no input shows that a bucket "
            "has never been versioned.",
            (item.fact,),
        )
        for item in FURTHER_ACTIONS
        if item.kind is FurtherKind.DENY_ONLY and item.stops is DenyStops.UNVERSIONED_OBJECTS
    }
)
_FURTHER_OF: Mapping[str, tuple[FurtherAction, ...]] = MappingProxyType(
    {
        action.lower(): tuple(item for item in FURTHER_ACTIONS if item.action == action)
        for action in dict.fromkeys(item.action for item in FURTHER_ACTIONS)
    }
)


def second_permissions(action: str) -> tuple[FurtherAction, ...]:
    """The second permissions of a counted action, compared as IAM does; empty for none."""
    return tuple(item for item in _FURTHER_OF.get(action.lower(), ()) if item.second)


def denying_actions(action: str) -> tuple[FurtherAction, ...]:
    """The deny-only further actions of a counted action, compared as IAM does."""
    return tuple(
        item for item in _FURTHER_OF.get(action.lower(), ()) if item.kind is FurtherKind.DENY_ONLY
    )


def further_actions(action: str) -> tuple[FurtherAction, ...]:
    """Every entry of ``FURTHER_ACTIONS`` for a counted action, second or not."""
    return _FURTHER_OF.get(action.lower(), ())


ASSUMED: tuple[Assumed, ...] = (
    SCOPED_GRANT_OF_UNLISTED_ACTION,
    COMMAND_ON_HARNESS_ARN,
    UPDATE_WITHOUT_PASS_ROLE,
    *_WITHOUT.values(),
    *_DENIED.values(),
    *_VERSIONED.values(),
)
"""Every open point the catalog names."""


class Gate(str, Enum):
    """What must hold of the target, or of the pair, for the hop to exist.

    The values are spelt as ``threatcode.agentcore.access.Gate`` spells them.
    """

    TARGET_USES_IAM_INBOUND_AUTH = "target_uses_iam_inbound_auth"
    TARGET_HAS_EXECUTION_ROLE = "target_has_execution_role"
    TARGET_ROLE_TRUSTS_AGENTCORE = "target_role_trusts_agentcore"
    TARGET_ROLE_TRUSTS_CALLER = "target_role_trusts_caller"
    TARGET_RESOURCE_POLICY_ADMITS_CALLER = "target_resource_policy_admits_caller"
    TARGET_IS_NOT_OWN = "target_is_not_own"
    TARGET_IS_OWN = "target_is_own"


class GateBasis(str, Enum):
    """What decides a gate."""

    FACT = "fact"
    """A derived fact of the target: the gate is open when it has ``GateInfo.value``,
    closed when it has another definite value, and not decided when it is unknown."""
    TRUST_POLICY = "trust_policy"
    """The trust policy of the target role, asked with ``threatcode.iam.trust``."""
    RESOURCE_POLICY = "resource_policy"
    """The resource policy attached to the target; ``RESOURCE_POLICY`` says how, and
    ``SERVICE_POLICIES`` where the other services write theirs."""
    OWNERSHIP = "ownership"
    """Whether the target is one of the entry's own targets: the entry itself, or a node
    its properties refer to directly that is not itself a runtime, a harness or a
    gateway (``threatcode.agentcore.access.own_targets``)."""


@dataclass(frozen=True)
class GateInfo:
    """How a gate is decided. A gate that is not decided makes the hop conditional."""

    meaning: str
    basis: GateBasis
    fact: str | None = None
    """For ``GateBasis.FACT``: the derived fact of the target that decides the gate."""
    value: FactValue | None = None
    """The value of that fact that opens the gate, as it is stored under ``_tc``: the
    boolean ``True`` for a tri-state fact, the text of an enum value otherwise."""
    facts: tuple[str, ...] = ()
    """Registry facts the gate rests on."""


@dataclass(frozen=True)
class ResourcePolicy:
    """Where the resource policy of a target is, and how it decides who reaches it.

    The policy of a target is the document of every resource of kind ``kind`` whose
    reference fact ``attached_by`` names the target; for a runtime, also of those that
    name one of its endpoints. It is evaluated with the IAM package, as the policy of
    the resource: ``threatcode.iam.decide(policies, action, arn,
    resource_policy=document)``, once per action the capability needs on the target.

    - No such resource in the input, and none whose ``attached_by`` is unknown: the
      gate is open. A policy the input does not create is outside what a scan sees.
    - An explicit Deny without a condition that covers the caller, the action and the
      target: the evaluator takes the request out of reach, and the gate is closed.
    - A caller pin, the form AWS documents for letting one role in: a Deny whose
      principal is ``*`` and whose only condition is one of ``caller_pin_operators`` on
      ``caller_pin_key``. It denies every caller whose role ARN matches none of the
      listed values (``threatcode.iam.match_arn``): closed for such a caller, no effect
      on a caller that matches one for certain, not decided when a match cannot be
      told. The evaluator alone reads any Deny with a condition as "may apply".
    - Any other Deny that may apply, and a document that cannot be read: not decided,
      so the hop is conditional, and it names the statement or the policy.
    - A policy resource whose ``attached_by`` is unknown may be attached to any target
      of ``resource_types``, and one the input creates only under a condition may be
      absent: where it would deny the request, that is not decided either.

    ``document`` names the property that holds the policy in each dialect.
    ``governed_actions`` are the actions AWS lists as supported in a resource policy.
    """

    resource_types: tuple[str, ...]
    kind: Kind
    attached_by: str
    document: tuple[tuple[str, str, str], ...]
    """Dialect, resource type and property path of the policy document."""
    governed_actions: tuple[str, ...]
    caller_pin_operators: tuple[str, ...]
    """Condition operators, in lower case and without ``IfExists``."""
    caller_pin_key: str
    facts: tuple[str, ...]


_RUNTIME_POLICY_ACTIONS = (
    "InvokeAgentRuntime",
    "InvokeAgentRuntimeForUser",
    "InvokeAgentRuntimeCommand",
    "InvokeAgentRuntimeCommandShell",
    "InvokeAgentRuntimeWithWebSocketStream",
    "InvokeAgentRuntimeWithWebSocketStreamForUser",
    "StopRuntimeSession",
    "GetAgentCard",
)
_MEMORY_POLICY_ACTIONS = (
    "GetMemory",
    "UpdateMemory",
    "DeleteMemory",
    "CreateEvent",
    "GetEvent",
    "DeleteEvent",
    "ListEvents",
    "ListActors",
    "ListSessions",
    "GetMemoryRecord",
    "ListMemoryRecords",
    "RetrieveMemoryRecords",
    "DeleteMemoryRecord",
    "BatchCreateMemoryRecords",
    "BatchUpdateMemoryRecords",
    "BatchDeleteMemoryRecords",
    "StartMemoryExtractionJob",
    "ListMemoryExtractionJobs",
)


def _policy_document() -> tuple[tuple[str, str, str], ...]:
    """The property that holds a resource policy, from the derived-fact table."""
    derivation = tc_facts.fact("allows_any_principal").derivation(Kind.RESOURCE_POLICY)
    return tuple((r.dialect.value, r.type_name, r.path) for r in derivation.readings)


RESOURCE_POLICY = ResourcePolicy(
    resource_types=(f"{_AC}:runtime", f"{_AC}:runtime-endpoint", f"{_AC}:gateway", f"{_AC}:memory"),
    kind=Kind.RESOURCE_POLICY,
    attached_by="attached_to",
    document=_policy_document(),
    governed_actions=_ac(*_RUNTIME_POLICY_ACTIONS, "InvokeGateway", *_MEMORY_POLICY_ACTIONS),
    caller_pin_operators=("arnnotequals", "arnnotlike", "stringnotequals", "stringnotlike"),
    caller_pin_key="aws:PrincipalArn",
    facts=(
        "aws.resource-policy.supported-resources",
        "aws.resource-policy.evaluation",
        "aws.resource-policy.caller-pin",
    ),
)
"""The resource policy of an AgentCore resource; ``SERVICE_POLICIES`` holds the others."""

GATES: Mapping[Gate, GateInfo] = MappingProxyType(
    {
        Gate.TARGET_USES_IAM_INBOUND_AUTH: GateInfo(
            "The target authenticates callers with SigV4. A runtime, a harness or a gateway "
            "with a JWT authorizer rejects a call that is only signed, so IAM permissions do "
            "not reach it. An unknown inbound auth leaves the hop unproven, never open.",
            GateBasis.FACT,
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
            GateBasis.FACT,
            fact="has_execution_role",
            value=True,
            facts=("research.beyondtrust.role-optional", "aws.mmds.credentials"),
        ),
        Gate.TARGET_ROLE_TRUSTS_AGENTCORE: GateInfo(
            f"The trust policy of the role lets the service principal "
            f"{AGENTCORE_SERVICE_PRINCIPAL} assume it. iam:PassRole on a role the service "
            "cannot assume creates nothing that runs as it.",
            GateBasis.TRUST_POLICY,
            facts=(
                "research.beyondtrust.agentcore-service-principal",
                "iam.agentcore.operation-actions",
            ),
        ),
        Gate.TARGET_ROLE_TRUSTS_CALLER: GateInfo(
            "The trust policy of the role allows the caller's role to assume it. An identity "
            "policy that allows sts:AssumeRole is not enough on its own.",
            GateBasis.TRUST_POLICY,
            facts=("iam.escalation-actions",),
        ),
        Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER: GateInfo(
            "The resource policy of the target does not deny the caller. An explicit Deny "
            "there overrides every Allow of the caller's own policies, which is how AWS "
            "says to keep other principals out of a runtime, and how a bucket, a secret, a "
            "repository or a table keeps out a role of its own account. A policy that "
            "cannot be read leaves the hop unproven. A target that carries no resource "
            "policy in the input, or is of a type that cannot carry one, passes.",
            GateBasis.RESOURCE_POLICY,
            facts=RESOURCE_POLICY.facts,
        ),
        Gate.TARGET_IS_NOT_OWN: GateInfo(
            "The target is not one of the entry's own targets. An entry's own targets are "
            "the entry itself and every node its properties refer to directly that is not "
            "itself a runtime, a harness or a gateway: another agent, or a gateway, is "
            "never the entry's own, however the entry names it.",
            GateBasis.OWNERSHIP,
        ),
        Gate.TARGET_IS_OWN: GateInfo(
            "The target is one of the entry's own targets: the entry itself, or a node its "
            "properties refer to directly that is not itself a runtime, a harness or a "
            "gateway.",
            GateBasis.OWNERSHIP,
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
    """The actions of ``any_of`` whose request always names a role: each counts for certain
    only when iam:PassRole is also allowed on the role the target runs as."""
    without_pass_role: Assumed | None = None
    """What an action of ``with_pass_role`` counts as when iam:PassRole is not allowed on
    that role: it holds conditionally, under this assumption. None: it does not count."""
    unlisted: Assumed | None = None
    """Set when the service reference lists no resource type for the actions. A statement
    whose resource is ``*`` then grants them for certain. A statement on a narrower
    resource that covers what ``on`` names (the target's ARN, or the ARNs of
    ``resource_types``) grants them conditionally, under this assumption. A statement
    that covers neither grants nothing."""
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
    only: tuple[str, ...] = ()
    """When set: the only actions that count on this target. Without it every action
    counts that the service reference lists for the target's resource type; this
    narrows that where an action lists the type and acts on another resource."""
    assumed: Assumed | None = None
    """Set when the service reference does not list the resource type for the actions and
    the target rests on another cited source: the capability holds on this target
    conditionally, under this assumption."""
    caveat: str = ""
    """What the sources say and do not say about the target, for a reader."""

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
    """Unique in the catalog."""
    summary: str
    """What the caller can do, in one sentence."""
    hop: HopKind
    needs: tuple[Requirement, ...]
    """Every requirement must be met, on the same target."""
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
    family: str = ""
    """The id the capability shares with others that are the same thing done another way;
    empty when it stands alone. A member's id is the family's, a dot and its own name."""

    @property
    def family_id(self) -> str:
        """The id of the family: ``family``, or the capability's own id when it has none."""
        return self.family or self.id

    @property
    def assumptions(self) -> tuple[Assumed, ...]:
        """Every open point a reach through the capability can rest on."""
        found = [target.assumed for target in self.targets]
        for requirement in self.needs:
            found.extend((requirement.unlisted, requirement.without_pass_role))
            for action in requirement.any_of:
                found.extend(item.without for item in second_permissions(action))
                for item in denying_actions(action):
                    found.append(item.denied)
                    if item.stops is DenyStops.UNVERSIONED_OBJECTS:
                        found.append(item.versioned)
        return tuple(dict.fromkeys(item for item in found if item is not None))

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
    assumed=COMMAND_ON_HARNESS_ARN,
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
_POLICY_ENGINE = Target(
    f"{_AC}:policy-engine",
    Kind.POLICY_ENGINE,
    # UpdatePolicy and DeletePolicy list the engine too, and act on a policy
    only=_ac("UpdatePolicyEngine", "CreatePolicy"),
)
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
# The resource policies of the other services
# ---------------------------------------------------------------------------

DIALECTS: Final = ("cloudformation", "terraform")


@dataclass(frozen=True)
class PolicyHolder:
    """Where an input writes the resource policy of a target, in one dialect.

    ``type_name`` is the resource type as the dialect writes it and ``document`` the
    dotted path of the property that holds the document. ``names_target`` is the
    property that names the target the policy is attached to; empty when the policy is
    a property of the target itself.
    """

    dialect: str
    type_name: str
    document: str
    names_target: str = ""


@dataclass(frozen=True)
class ServicePolicy:
    """The resource policy of a target of another service than AgentCore.

    It is evaluated as ``ResourcePolicy`` says, with the same caller pin: its Deny
    statements are given to the evaluator with the role's own policies, so that a Deny
    that applies for certain closes the hop, one that may apply makes it conditional,
    and a document that cannot be read leaves it conditional and the role not
    evaluated in full. What such a policy allows on its own is not asked.

    ``resource_types`` are the IAM resource types it governs and ``targets`` the
    targets of the catalog whose nodes carry it. The actions it governs are every
    action of ``service`` that the vendored service reference scopes to one of those
    types (``governed_actions``). ``holders`` say where the input writes it.
    """

    service: str
    resource_types: tuple[str, ...]
    targets: tuple[Target, ...]
    holders: tuple[PolicyHolder, ...]

    @property
    def governed_actions(self) -> tuple[str, ...]:
        names = {name.partition(":")[2] for name in self.resource_types}
        return tuple(
            action.qualified_name
            for action in snapshots.iam_actions(self.service)
            if names & set(action.resource_types)
        )


SERVICE_POLICIES: tuple[ServicePolicy, ...] = (
    ServicePolicy(
        "s3",
        ("s3:bucket", "s3:object"),
        (_BUCKET_OBJECTS,),
        (
            PolicyHolder("cloudformation", "AWS::S3::BucketPolicy", "PolicyDocument", "Bucket"),
            PolicyHolder("terraform", "aws_s3_bucket_policy", "policy", "bucket"),
            # Deprecated by the provider, and still an argument of 6.73.0
            PolicyHolder("terraform", "aws_s3_bucket", "policy"),
        ),
    ),
    ServicePolicy(
        "secretsmanager",
        ("secretsmanager:Secret",),
        (_SECRET,),
        (
            PolicyHolder(
                "cloudformation",
                "AWS::SecretsManager::ResourcePolicy",
                "ResourcePolicy",
                "SecretId",
            ),
            PolicyHolder("terraform", "aws_secretsmanager_secret_policy", "policy", "secret_arn"),
            PolicyHolder("terraform", "aws_secretsmanager_secret", "policy"),
        ),
    ),
    ServicePolicy(
        "ecr",
        ("ecr:repository",),
        (_REPOSITORY,),
        (
            PolicyHolder("cloudformation", "AWS::ECR::Repository", "RepositoryPolicyText"),
            PolicyHolder("terraform", "aws_ecr_repository_policy", "policy", "repository"),
        ),
    ),
    ServicePolicy(
        "dynamodb",
        ("dynamodb:table",),
        (_TABLE,),
        (
            PolicyHolder("cloudformation", "AWS::DynamoDB::Table", "ResourcePolicy.PolicyDocument"),
            PolicyHolder("terraform", "aws_dynamodb_resource_policy", "policy", "resource_arn"),
        ),
    ),
)
"""The resource policies of the targets of other services that can deny a caller.

Every target of the catalog whose service has resource policies is here, but two: a
Lambda function, whose policy only ever allows (``AWS::Lambda::Permission`` and
``aws_lambda_permission`` add one Allow statement each), and a role, whose trust
policy the trust gates read.
"""

# ---------------------------------------------------------------------------
# Action sets
# ---------------------------------------------------------------------------

_EXEC = _ac("InvokeAgentRuntimeCommand", "InvokeAgentRuntimeCommandShell")
_NEW_RUNTIME = (f"{_AC}:runtime", f"{_AC}:runtime-endpoint")
_CALLER_IDENTITY = (f"{_AC}:workload-identity", f"{_AC}:workload-identity-directory")

_MEMORY_READ = _ac(
    "GetEvent",
    "ListEvents",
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
    "CreatePolicy",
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
_SELF_MODIFY = tuple(action for action in _TAMPER if action != f"{_AC}:DeleteMemory")
"""What ``control.self_modify`` counts: every tamper action but DeleteMemory, which
removes a memory and changes no control around the agent."""
_SELF_MODIFY_TARGETS = tuple(target for target in _TAMPER_TARGETS if target is not _MEMORY)
"""Without DeleteMemory no action of ``_SELF_MODIFY`` applies to a memory."""
_TAMPER_FACTS = (
    "iam.agentcore.control-plane",
    "iam.agentcore.operation-actions",
    "iam.agentcore.memory-ingestion",
    "aws.policy.update-gateway-disables",
)
_TAMPER_CAVEATS = (
    "UpdateAgentRuntime and UpdateGateway always name a role in the request (roleArn is "
    "required in the API reference of both, read on 2026-11-22), and the service reference "
    "lists iam:PassRole for both operations, so each is certain only with iam:PassRole on "
    "the role the target runs as. AWS's page on enforcement modes speaks of the "
    "UpdateGateway permission alone (fact aws.policy.update-gateway-disables), and no "
    "source says whether a request that repeats the role the resource already has needs "
    "iam:PassRole. Without it either update is therefore conditional, not absent.",
    "CreatePolicy adds a policy to an engine: a permit that covers every call is one "
    "request, and the service reference lists no other action for the operation.",
    "On a policy engine only UpdatePolicyEngine and CreatePolicy count. UpdatePolicy and "
    "DeletePolicy list the engine as a resource type too; they act on a policy and count "
    "on a policy, with its engine.",
    "UpdateHarness and UpdateMemory are not counted: the service reference lists further "
    "actions for their operations and no source read says which a plain request needs.",
)
_PASS_ROLE_FACTS = (
    "research.beyondtrust.new-resource-permissions",
    "research.beyondtrust.agentcore-service-principal",
    "research.beyondtrust.microvm-credentials",
    "iam.agentcore.operation-actions",
    "iam.escalation-actions",
)
_PASS_ROLE_CAVEAT = (
    "The action set is the one the BeyondTrust write-up found necessary. AWS's service "  # noqa: S105
    "reference agrees on iam:PassRole and the create action and lists fewer of the others, "
    "so a role may succeed with less than the catalog asks for. The condition key "
    "iam:PassedToService is not evaluated."
)
_CREATE_CAVEAT = (
    "The create action lists no resource type in the service reference. Allowed on * it "
    "is certain; allowed on a resource that covers the ARNs of what it creates, as "
    "BedrockAgentCoreFullAccess allows it, it is conditional "
    "(SCOPED_GRANT_OF_UNLISTED_ACTION)."
)


PASS_ROLE_CREATE = "iam.pass_role_create"  # noqa: S105 - a capability id
"""The family of the capabilities that create a resource with a role the caller may pass."""


def _pass_role(
    suffix: str,
    what: str,
    needs: tuple[Requirement, ...],
    caveats: tuple[str, ...] = (),
    provenance: Provenance = Provenance.DOCS_DERIVED,
) -> Capability:
    return Capability(
        id=f"{PASS_ROLE_CREATE}.{suffix}",
        family=PASS_ROLE_CREATE,
        summary=(
            f"Create {what} that runs as a role the cited iam:PassRole grant lets the "
            "caller pass, and read that role's credentials from inside it."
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
        provenance=provenance,
        caveats=(_PASS_ROLE_CAVEAT, _CREATE_CAVEAT, *caveats),
    )


def _new(resource_types: tuple[str, ...], *names: str) -> Requirement:
    return Requirement(_ac(*names), On.NEW_RESOURCE, resource_types)


def _create(created: str, *names: str) -> Requirement:
    """A create or stream action for which the service reference lists no resource type,
    asked for on the resource it creates or opens."""
    return Requirement(
        _ac(*names),
        On.NEW_RESOURCE,
        (f"{_AC}:{created}",),
        unlisted=SCOPED_GRANT_OF_UNLISTED_ACTION,
    )


_NEW_RUNTIME_STEPS = (
    _create("runtime", "CreateAgentRuntime"),
    _new((f"{_AC}:runtime",), "CreateAgentRuntimeEndpoint"),
    _new(_CALLER_IDENTITY, "CreateWorkloadIdentity"),
    Requirement(_EXEC, On.NEW_RESOURCE, _NEW_RUNTIME),
)


def _control(
    capability_id: str,
    summary: str,
    actions: tuple[str, ...],
    targets: tuple[Target, ...],
    gates: tuple[Gate, ...],
    severity: Severity,
    owasp: tuple[str, ...],
    caveats: tuple[str, ...] = (),
) -> Capability:
    return Capability(
        id=capability_id,
        summary=summary,
        hop=HopKind.INFLUENCE,
        needs=(
            Requirement(
                actions,
                with_pass_role=_TAMPER_WITH_ROLE,
                without_pass_role=UPDATE_WITHOUT_PASS_ROLE,
            ),
        ),
        targets=targets,
        gates=gates,
        severity=severity,
        owasp_agentic=owasp,
        attack=("T1098", "T1548"),
        facts=_TAMPER_FACTS,
        caveats=(*_TAMPER_CAVEATS, *caveats),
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
        gates=(Gate.TARGET_USES_IAM_INBOUND_AUTH, Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER),
        severity=Severity.MEDIUM,
        owasp_agentic=("ASI07", "ASI03"),
        attack=("T1078.004",),
        provenance=Provenance.LIVE_PROVEN,
        facts=(
            "iam.agentcore.runtime-invoke",
            "aws.runtime.endpoint-authorization",
            "research.unit42.wildcard-role",
            "research.mitigant.four-statements",
        ),
        caveats=(
            "InvokeAgentRuntimeWithWebSocketStream is a second way in whose requirements "
            "the service reference does not publish. It is not counted, so a role that "
            "holds only it is not reported.",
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
        gates=(Gate.TARGET_USES_IAM_INBOUND_AUTH, Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER),
        severity=Severity.HIGH,
        owasp_agentic=("ASI05", "ASI03"),
        attack=("T1651", "T1552.005"),
        provenance=Provenance.LIVE_PROVEN,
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
            "On a harness the hop is conditional at best: which ARN IAM checks for a "
            "command sent to a harness is not in the service reference "
            "(COMMAND_ON_HARNESS_ARN).",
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
        provenance=Provenance.LIVE_PROVEN,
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
            Requirement(
                _ac("ConnectBrowserAutomationStream"),
                unlisted=SCOPED_GRANT_OF_UNLISTED_ACTION,
            ),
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
            "ConnectBrowserAutomationStream lists no resource type in the service reference "
            "and AWS's example policy scopes it to browser ARNs. On * it is certain; on a "
            "resource that covers the browser it is conditional "
            "(SCOPED_GRANT_OF_UNLISTED_ACTION).",
            "AWS's example policies name browsers of the account as browser/*, where the "
            "service reference gives a custom browser the ARN form browser-custom/. The "
            "catalog tests a grant against the form of the service reference, so a role "
            "that copies the example is not reported for a custom browser.",
            "A session can also be driven through the InvokeBrowser API, whose permission "
            "is not published.",
        ),
    ),
    Capability(
        id="memory.read",
        summary="Read the conversations and the extracted records another agent keeps.",
        hop=HopKind.ACCESS,
        needs=(Requirement(_MEMORY_READ),),
        targets=(_MEMORY,),
        gates=(Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI06", "ASI03"),
        attack=("T1213",),
        facts=(
            "iam.agentcore.memory-actions",
            "research.unit42.wildcard-role",
            "research.mitigant.four-statements",
        ),
        caveats=(
            "ListSessions and ListActors are not counted: they return the identifiers of "
            "sessions and actors, not what was said or stored, so a role that holds only "
            "them raises no finding.",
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
        gates=(Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER,),
        severity=Severity.HIGH,
        owasp_agentic=("ASI06",),
        attack=("T1565.001",),
        facts=(
            "iam.agentcore.memory-actions",
            "iam.agentcore.memory-ingestion",
            "research.unit42.wildcard-role",
            "research.mitigant.four-statements",
        ),
    ),
    Capability(
        id="image.pull",
        summary="Pull another agent's container image, with its code and whatever is baked in.",
        hop=HopKind.ACCESS,
        needs=(
            Requirement(("ecr:BatchGetImage",)),
            Requirement(("ecr:GetDownloadUrlForLayer",)),
            Requirement(("ecr:GetAuthorizationToken",), On.ANY_RESOURCE),
        ),
        targets=(_REPOSITORY,),
        gates=(Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER,),
        severity=Severity.MEDIUM,
        owasp_agentic=("ASI04", "ASI03"),
        attack=("T1530",),
        provenance=Provenance.LIVE_PROVEN,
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
        hop=HopKind.ACCESS,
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
        hop=HopKind.ACCESS,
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
        gates=(Gate.TARGET_USES_IAM_INBOUND_AUTH, Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER),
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
        _TAMPER,
        _TAMPER_TARGETS,
        (Gate.TARGET_IS_NOT_OWN, Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER),
        Severity.HIGH,
        ("ASI03", "ASI10"),
    ),
    _control(
        "control.self_modify",
        "Change the agent's own runtime, gateway, resource policy or policies, which lets a "
        "hijacked agent keep its foothold and remove the controls around it.",
        _SELF_MODIFY,
        _SELF_MODIFY_TARGETS,
        (Gate.TARGET_IS_OWN,),
        Severity.MEDIUM,
        ("ASI10",),
        (
            "DeleteMemory is not counted here: deleting the agent's own memory removes no "
            "control around the agent, and no other action counted here applies to a "
            "memory. It is counted under control.tamper on a memory that is not the "
            "agent's own. No action counted here is one a resource policy governs, so the "
            "resource policy gate does not apply.",
        ),
    ),
    _pass_role(
        "runtime",
        "a runtime",
        _NEW_RUNTIME_STEPS,
        (
            "The last step is the command action, as the write-up lists it. Invoking the "
            "new runtime would run the caller's own image as the role too; the write-up's "
            "table does not list that, so InvokeAgentRuntime is not counted in its place.",
        ),
    ),
    _pass_role(
        "harness",
        "a harness",
        (
            _create("harness", "CreateHarness"),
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
            _create("code-interpreter-custom", "CreateCodeInterpreter"),
            _new((f"{_AC}:code-interpreter-custom",), "StartCodeInterpreterSession"),
            _new((f"{_AC}:code-interpreter-custom",), "InvokeCodeInterpreter"),
        ),
        provenance=Provenance.LIVE_PROVEN,
    ),
    _pass_role(
        "browser",
        "a custom browser",
        (
            _create("browser-custom", "CreateBrowser"),
            _new((f"{_AC}:browser-custom",), "StartBrowserSession"),
            _create("browser-custom", "ConnectBrowserAutomationStream"),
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
        hop=HopKind.ACCESS,
        needs=(Requirement(("secretsmanager:GetSecretValue",)),),
        targets=(_SECRET,),
        gates=(Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER,),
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
        hop=HopKind.ACCESS,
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
        gates=(Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER,),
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
        hop=HopKind.ACCESS,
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
        gates=(Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER,),
        severity=Severity.MEDIUM,
        owasp_agentic=("ASI03",),
        attack=("T1565.001",),
        facts=("iam.escalation-actions",),
        caveats=("For S3 the action is asked for on the objects of the bucket.",),
    ),
    Capability(
        id="payments.process",
        summary="Process a payment through a payment manager.",
        hop=HopKind.ACCESS,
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


def _with_exceptions(item: Capability) -> Capability:
    """The capability with one caveat for each further action it does not ask for."""
    named = [
        further.caveat
        for requirement in item.needs
        for action in requirement.any_of
        for further in further_actions(action)
        if not further.second
    ]
    added = tuple(caveat for caveat in dict.fromkeys(named) if caveat not in item.caveats)
    return replace(item, caveats=(*item.caveats, *added)) if added else item


CAPABILITIES = tuple(_with_exceptions(item) for item in CAPABILITIES)

_BY_ID: Mapping[str, Capability] = MappingProxyType({item.id: item for item in CAPABILITIES})


def capability(capability_id: str) -> Capability:
    """The capability with this id. Raises ``KeyError`` when the catalog has none.

    A family id is not the id of a capability; ``resolve`` takes either.
    """
    return _BY_ID[capability_id]


def families() -> tuple[str, ...]:
    """The id of every family that has more than its own member, in catalog order."""
    return tuple(dict.fromkeys(item.family for item in CAPABILITIES if item.family))


def members(family_id: str) -> tuple[Capability, ...]:
    """The capabilities of a family, in catalog order; empty when there is no such family."""
    return tuple(item for item in CAPABILITIES if item.family == family_id)


def resolve(capability_or_family_id: str) -> tuple[Capability, ...]:
    """The capabilities an id stands for: the one with that id, or the members of that family.

    Raises ``KeyError`` when the id is neither.
    """
    found = _BY_ID.get(capability_or_family_id)
    if found is not None:
        return (found,)
    of_family = members(capability_or_family_id)
    if not of_family:
        raise KeyError(capability_or_family_id)
    return of_family


def known_ids() -> frozenset[str]:
    """Every id a consumer may name: the id of each capability and of each family."""
    return frozenset(_BY_ID) | frozenset(families())


def actions_on(requirement: Requirement, target: Target) -> tuple[str, ...]:
    """The actions of a requirement that count on a target, in the order it names them.

    For a requirement on the target these are the actions the service reference lists
    for the target's resource type, narrowed to ``Target.only`` when that is set. A
    target with an ``assumed`` is not listed for them, and an ``unlisted`` requirement
    lists no type at all: there every action counts. A requirement that is not asked
    for on the target (a new resource, the caller's identity, any resource) does not
    depend on the target, and every action of it counts.
    """
    if requirement.on is not On.TARGET or requirement.unlisted is not None:
        return requirement.any_of
    if target.assumed is not None:
        fitting = requirement.any_of
    else:
        fitting = tuple(
            action
            for action in requirement.any_of
            if target.resource_type in (_applies_to(action) or ())
        )
    if target.only:
        fitting = tuple(action for action in fitting if action in target.only)
    return fitting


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
    """The registry facts the catalog cites, for ``validators.check_citations``.

    One entry per capability, then one per open point (``ASSUMED``), one per gate that
    cites facts, and one for the resource policy.
    """
    found = [Citation(item.id, item.facts, item.either) for item in CAPABILITIES]
    found.extend(Citation(f"assumption {item.id}", item.facts, item.either) for item in ASSUMED)
    found.extend(
        Citation(f"further action {item.further} of {item.action}", (item.fact,), ())
        for item in FURTHER_ACTIONS
        if not item.second
    )
    found.extend(
        Citation(f"gate {gate.value}", info.facts, ()) for gate, info in GATES.items() if info.facts
    )
    return tuple(found)


# ---------------------------------------------------------------------------
# Self-check
# ---------------------------------------------------------------------------


def _applies_to(action: str) -> tuple[str, ...] | None:
    """The resource types an action applies to, as ``service:name``; None when unknown."""
    entry = snapshots.iam_action(action)
    if entry is None:
        return None
    return tuple(f"{entry.service}:{name}" for name in entry.resource_types)


def _has_resource_type(name: str) -> bool:
    service, _, short = name.partition(":")
    return snapshots.iam_resource_type(service, short) is not None


def _requirement_problems(item: Capability, requirement: Requirement) -> list[str]:
    where = f"{item.id}: {' or '.join(requirement.any_of)}"
    if not requirement.any_of:
        return [f"{item.id}: a requirement names no action"]
    scopes, problems = _action_scopes(item, requirement)
    problems.extend(_pass_role_problems(requirement, where))
    problems.extend(_resource_type_problems(requirement, where))
    problems.extend(_scope_problems(item, requirement, where, scopes))
    return problems


def _action_scopes(
    item: Capability, requirement: Requirement
) -> tuple[dict[str, tuple[str, ...]], list[str]]:
    """The resource types each action of a requirement applies to, by action, for the
    actions the vendored reference lists; and a problem for each it does not."""
    problems: list[str] = []
    scopes: dict[str, tuple[str, ...]] = {}
    for action in requirement.any_of:
        applies = _applies_to(action)
        if applies is None:
            problems.append(f"{item.id}: {action} is not in the vendored service reference")
        else:
            scopes[action] = applies
    return scopes, problems


def _pass_role_problems(requirement: Requirement, where: str) -> list[str]:
    problems: list[str] = []
    stray = sorted(set(requirement.with_pass_role) - set(requirement.any_of))
    if stray:
        problems.append(f"{where}: with_pass_role names {', '.join(stray)}, not among its actions")
    for action in requirement.with_pass_role:
        service, _, name = action.partition(":")
        operation = snapshots.iam_operation(service, name)
        if operation is None or PASS_ROLE not in operation.action_names:
            problems.append(f"{where}: the reference lists no iam:PassRole for {action}")
    if requirement.without_pass_role is not None and not requirement.with_pass_role:
        problems.append(f"{where}: without_pass_role goes with actions that name a role")
    return problems


def _resource_type_problems(requirement: Requirement, where: str) -> list[str]:
    problems: list[str] = []
    needs_types = requirement.on in (On.NEW_RESOURCE, On.CALLER_WORKLOAD_IDENTITY)
    if needs_types != bool(requirement.resource_types):
        problems.append(f"{where}: resource types go with a new resource or the caller's identity")
    for wanted in requirement.resource_types:
        if not _has_resource_type(wanted):
            problems.append(f"{where}: {wanted} is not a resource type of the reference")
    return problems


def _scope_problems(
    item: Capability,
    requirement: Requirement,
    where: str,
    scopes: dict[str, tuple[str, ...]],
) -> list[str]:
    """Whether what each action applies to fits where the requirement asks for it."""
    problems: list[str] = []
    if requirement.unlisted is not None:
        if requirement.on not in (On.TARGET, On.NEW_RESOURCE):
            problems.append(
                f"{where}: an unlisted action is asked for on the target or on a new one"
            )
        for action, applies in scopes.items():
            if applies:
                problems.append(
                    f"{where}: {action} takes a resource type, so it is not an unlisted action"
                )
        return problems
    if requirement.on is On.ANY_RESOURCE:
        for action, applies in scopes.items():
            if applies:
                problems.append(f"{where}: {action} takes a resource type, so it is not on *")
        return problems
    for action, applies in scopes.items():
        if not applies:
            problems.append(
                f"{where}: {action} takes no resource type; say what a scoped grant of it "
                "counts as (unlisted), or ask for it on any resource"
            )
    if requirement.on is On.TARGET:
        problems.extend(_target_scope_problems(item, requirement, where, scopes))
    else:
        for action, applies in scopes.items():
            for wanted in requirement.resource_types:
                if applies and wanted not in applies:
                    problems.append(f"{where}: {action} does not apply to {wanted}")
    return problems


def _target_scope_problems(
    item: Capability,
    requirement: Requirement,
    where: str,
    scopes: dict[str, tuple[str, ...]],
) -> list[str]:
    """Whether the actions of a requirement on the target apply to each target."""
    problems: list[str] = []
    for target in item.targets:
        fitting = [a for a, applies in scopes.items() if target.resource_type in applies]
        if not fitting and target.assumed is None:
            problems.append(f"{where}: no action applies to {target.resource_type}")
        if fitting and target.assumed is not None:
            problems.append(
                f"{where}: the reference lists {target.resource_type} for "
                f"{', '.join(fitting)}, so the target needs no assumption"
            )
        for action in fitting:
            for extra in target.also:
                if extra not in scopes[action]:
                    problems.append(f"{where}: {action} does not apply to {extra}")
        if not actions_on(requirement, target):
            problems.append(f"{where}: no action counts on {target.resource_type}")
    return problems


def _target_problems(item: Capability, target: Target) -> list[str]:
    problems: list[str] = []
    where = f"{item.id}: target {target.resource_type}"
    if not target.arn_formats:
        problems.append(f"{where}: the vendored service reference has no such resource type")
    for extra in target.also:
        if not _has_resource_type(extra):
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
    for action in target.only:
        if action not in item.actions:
            problems.append(f"{where}: only names {action}, which the capability does not")
        elif target.resource_type not in (_applies_to(action) or ()):
            problems.append(f"{where}: only names {action}, which does not apply to it")
    if target.assumed is not None and not target.caveat.strip():
        problems.append(f"{where}: a target that rests on an assumption says so in its caveat")
    return problems


def _gate_problems() -> list[str]:
    problems = _gate_table_problems()
    problems.extend(_resource_policy_problems())
    problems.extend(_service_policy_problems())
    return problems


def _gate_table_problems() -> list[str]:
    """Whether every gate is described and the fact a gate rests on stores its value."""
    problems: list[str] = []
    for gate in Gate:
        info = GATES.get(gate)
        if info is None:
            problems.append(f"the gate {gate.value} is not described")
            continue
        if (info.basis is GateBasis.FACT) != (info.fact is not None and info.value is not None):
            problems.append(f"gate {gate.value}: a fact and its value go with the basis fact")
        elif info.fact is not None:
            try:
                entry = tc_facts.fact(info.fact)
            except KeyError:
                problems.append(f"gate {gate.value}: {info.fact} is not a derived fact")
                continue
            if not any(
                info.value is held or (info.value == held and type(info.value) is type(held))
                for held in entry.stored_values
            ):
                problems.append(
                    f"gate {gate.value}: {info.value!r} is not a value {entry.key} is stored with"
                )
    return problems


def _resource_policy_problems() -> list[str]:
    """Whether the description of the AgentCore resource policy fits the vendored data."""
    problems: list[str] = []
    policy = RESOURCE_POLICY
    for name in policy.resource_types:
        if not _has_resource_type(name):
            problems.append(f"resource policy: {name} is not a resource type of the reference")
    for action in policy.governed_actions:
        if not snapshots.is_known_action(action):
            problems.append(f"resource policy: {action} is not in the vendored service reference")
    try:
        attached = tc_facts.fact(policy.attached_by)
    except KeyError:
        problems.append(f"resource policy: {policy.attached_by} is not a derived fact")
    else:
        if policy.kind not in attached.kinds or attached.type is not tc_facts.FactType.REFERENCE:
            problems.append(
                f"resource policy: {attached.key} is not a reference fact of {policy.kind.value}"
            )
    if not policy.document or not policy.caller_pin_operators or not policy.caller_pin_key:
        problems.append("resource policy: names no document or no caller pin")
    if any(operator != operator.lower() for operator in policy.caller_pin_operators):
        problems.append("resource policy: caller pin operators are written in lower case")
    return problems


def _governed_by_resource_policy(item: Capability) -> bool:
    """Whether a resource policy can decide the capability on one of its targets."""
    described = [(RESOURCE_POLICY.resource_types, RESOURCE_POLICY.governed_actions)]
    described.extend((item.resource_types, item.governed_actions) for item in SERVICE_POLICIES)
    for types, actions in described:
        governed = set(actions)
        for target in item.targets:
            if target.resource_type not in types:
                continue
            for requirement in item.needs:
                if requirement.on is On.TARGET and governed & set(actions_on(requirement, target)):
                    return True
    return False


def _service_policy_problems() -> list[str]:
    """Problems with ``SERVICE_POLICIES``; an empty list means they fit the catalog and the data."""
    problems: list[str] = []
    seen: set[tuple[str, str, str]] = set()
    for policy in SERVICE_POLICIES:
        where = f"resource policy of {policy.service}"
        for name in policy.resource_types:
            if not name.startswith(f"{policy.service}:") or not _has_resource_type(name):
                problems.append(f"{where}: {name} is not a resource type of the service")
        if not policy.governed_actions:
            problems.append(f"{where}: governs no action")
        for target in policy.targets:
            if target.resource_type not in policy.resource_types:
                problems.append(f"{where}: governs no {target.resource_type}")
        for dialect in DIALECTS:
            if not any(holder.dialect == dialect for holder in policy.holders):
                problems.append(f"{where}: is written nowhere in {dialect}")
        for holder in policy.holders:
            key = (holder.dialect, holder.type_name, holder.document)
            if holder.dialect not in DIALECTS or key in seen:
                problems.append(f"{where}: {holder} is not one holder of one dialect")
            seen.add(key)
            if holder.names_target:
                continue
            # A policy written on the target itself is a property of the target's type
            declared = {
                target.cloudformation_type
                if holder.dialect == "cloudformation"
                else target.terraform_type
                for target in policy.targets
            }
            if holder.type_name not in declared:
                problems.append(f"{where}: {holder.type_name} declares no target of it")
            elif holder.dialect == "cloudformation" and not snapshots.has_property(
                holder.type_name, holder.document
            ):
                problems.append(f"{where}: {holder.type_name} has no {holder.document}")
    return problems


def _resource_types_of(action: str) -> tuple[str, ...] | None:
    """The resource types of an action, by name; None when its service is not vendored."""
    try:
        entry = snapshots.iam_action(action)
    except snapshots.UnknownServiceError:
        return None
    return entry.resource_types if entry is not None else ()


def _operation_actions(action: str) -> tuple[str, ...] | None:
    """The actions the reference lists for the operation of an action's name; None for none."""
    service, _, name = action.partition(":")
    operation = snapshots.iam_operation(service, name)
    return operation.action_names if operation is not None else None


def _marks(found: facts.Fact, entry: FurtherAction) -> bool:
    """Whether the fact names ``entry.further`` as what it is about, for the operation.

    The marker is an iam-operation check of the counted action's operation whose
    ``further`` lists the further action. The operation lists every further action, so
    the check alone does not show which of them the fact speaks of.
    """
    service, _, name = entry.action.partition(":")
    return any(
        check.kind == "iam-operation"
        and (check.get("service"), check.get("operation")) == (service, name)
        and entry.further in (check.get("further") or ())
        for check in found.checks
    )


def further_action_problems() -> list[str]:
    """Problems with ``FURTHER_ACTIONS`` against the vendored service reference.

    Every further action the reference lists for the operation of a counted action is
    accounted for: asked for by another requirement of the same capability on its own
    (all requirements have to be met), ``iam:PassRole`` of ``with_pass_role``, or an
    entry of the table. Every entry is one the reference lists, for an action the
    catalog counts; where it is asked fits the resource types; an exception or a
    deny-only entry names its fact in its caveat, that fact is a verified fact of the
    registry, and an iam-operation check of the fact names the further action among
    those the fact is about (``further``); a deny-only entry is asked on the action's
    own places.
    """
    registry = facts.load_facts()
    problems, counted = _unaccounted_further_actions()
    for entry in FURTHER_ACTIONS:
        problems.extend(_further_entry_problems(entry, counted, registry))
    return problems


def _unaccounted_further_actions() -> tuple[list[str], set[str]]:
    """A problem for each further action the reference lists for a counted action that
    the catalog neither asks for nor records; and every counted action, in lower case."""
    problems: list[str] = []
    counted: set[str] = set()
    for item in CAPABILITIES:
        for index, requirement in enumerate(item.needs):
            alone = {
                other.any_of[0].lower()
                for position, other in enumerate(item.needs)
                if position != index and len(other.any_of) == 1
            }
            for action in requirement.any_of:
                counted.add(action.lower())
                listed = _operation_actions(action) or ()
                table = {entry.further.lower() for entry in further_actions(action)}
                for further in listed:
                    low = further.lower()
                    if low == action.lower() or low in alone or low in table:
                        continue
                    if further == PASS_ROLE and action in requirement.with_pass_role:
                        continue
                    problems.append(
                        f"{item.id}: the reference lists {further} for {action}, and the "
                        "catalog neither asks for it nor records why not"
                    )
    return problems, counted


def _further_entry_problems(
    entry: FurtherAction, counted: set[str], registry: facts.FactRegistry
) -> list[str]:
    problems: list[str] = []
    where = f"further action {entry.further} of {entry.action}"
    if entry.action.lower() not in counted:
        problems.append(f"{where}: no capability counts {entry.action}")
    operation = _operation_actions(entry.action)
    if operation is None or entry.further not in operation:
        problems.append(f"{where}: the reference does not list it for the operation")
    if not entry.second:
        problems.extend(_further_fact_problems(entry, where, registry))
        if entry.kind is FurtherKind.EXCEPTION:
            return problems
    elif entry.fact or entry.caveat or entry.stops is not DenyStops.EVERY:
        problems.append(f"{where}: a second permission rests on no fact and carries no caveat")
    problems.extend(_further_place_problems(entry, where))
    return problems


def _further_fact_problems(
    entry: FurtherAction, where: str, registry: facts.FactRegistry
) -> list[str]:
    """Whether an exception or a deny-only entry rests on a verified fact about it."""
    problems: list[str] = []
    if not entry.fact or not entry.caveat:
        problems.append(f"{where}: an {entry.kind.value} entry names a fact and a caveat")
    if entry.fact not in entry.caveat:
        problems.append(f"{where}: the caveat names no fact {entry.fact}")
    found = registry.get(entry.fact)
    if found is None:
        problems.append(f"{where}: the registry has no fact {entry.fact}")
    elif not found.verified:
        problems.append(f"{where}: the fact {entry.fact} is not verified")
    elif not _marks(found, entry):
        problems.append(f"{where}: the fact {entry.fact} is not about {entry.further}")
    if entry.kind is FurtherKind.DENY_ONLY and (
        entry.asked_on is not AskedOn.THE_TARGET or entry.resource_type
    ):
        problems.append(f"{where}: a Deny of it is asked on the action's own places")
    if entry.stops is not DenyStops.EVERY and (
        entry.kind is not FurtherKind.DENY_ONLY or entry.action != "s3:DeleteObject"
    ):
        problems.append(f"{where}: only a deny-only entry of s3:DeleteObject is narrowed")
    return problems


def _further_place_problems(entry: FurtherAction, where: str) -> list[str]:
    """Whether where a further action is asked fits the resource types it applies to."""
    problems: list[str] = []
    own = set(_resource_types_of(entry.action) or ())
    types = _resource_types_of(entry.further)
    if entry.asked_on is AskedOn.THE_TARGET and types is not None and not own & set(types):
        problems.append(f"{where}: applies to no resource type of {entry.action}")
    if entry.asked_on is AskedOn.ANY_RESOURCE and types != ():
        problems.append(f"{where}: is asked on * but takes a resource type")
    if entry.asked_on is AskedOn.ITS_OWN_TYPE:
        service, _, name = entry.resource_type.partition(":")
        if (
            types is None
            or name not in types
            or service != entry.further.partition(":")[0]
            or snapshots.iam_resource_type(service, name) is None
        ):
            problems.append(f"{where}: {entry.resource_type} is not a type it applies to")
    elif entry.resource_type:
        problems.append(f"{where}: a resource type goes with ITS_OWN_TYPE only")
    return problems


def check_catalog() -> list[str]:
    """Problems with the catalog; an empty list means it agrees with the vendored data.

    For every capability: its id, its family and its mappings are well formed; an
    ``assume`` hop says which role it gains and no other hop gains one; every action
    exists in the vendored service reference and applies to the resource types it is
    asked for on (a target with an ``assumed`` is the stated exception); an action the
    reference lists no resource type for is asked for as ``unlisted`` or on any
    resource, and no other action is; ``with_pass_role`` is backed by the operation's
    entry in the reference; every target is a resource type of the reference; every
    gate fits the targets, and the resource policy gate is on exactly the capabilities
    a resource policy can decide. The gates and the resource policy are checked
    against the derived-fact table. Citations are checked by
    ``validators.check_citations`` with ``citations``.
    """
    problems: list[str] = [*_gate_problems(), *further_action_problems()]
    ids = [item.id for item in CAPABILITIES]
    for duplicate in sorted({i for i in ids if ids.count(i) > 1}):
        problems.append(f"the capability {duplicate} is in the catalog twice")
    listed = {item.id for item in ASSUMED}
    if len(listed) != len(ASSUMED):
        problems.append("two open points share an id")
    for item in CAPABILITIES:
        problems.extend(_capability_label_problems(item, ids, listed))
        problems.extend(_capability_gate_problems(item))
        for requirement in item.needs:
            problems.extend(_requirement_problems(item, requirement))
        for target in item.targets:
            problems.extend(_target_problems(item, target))
    return problems


def _capability_label_problems(item: Capability, ids: list[str], listed: set[str]) -> list[str]:
    """Whether a capability's id, family, summary, hop, mappings and open points are well
    formed; ``ids`` are the ids of the catalog and ``listed`` those of ``ASSUMED``."""
    problems: list[str] = []
    if not _ID_RE.fullmatch(item.id):
        problems.append(f"{item.id!r} is not a capability id such as runtime.exec")
    if item.family and (item.family in ids or not item.id.startswith(f"{item.family}.")):
        problems.append(
            f"{item.id}: a family is no capability's id and is the start of its members' ids"
        )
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
    for assumed in item.assumptions:
        if assumed.id not in listed:
            problems.append(f"{item.id}: the open point {assumed.id} is not in ASSUMED")
    return problems


def _capability_gate_problems(item: Capability) -> list[str]:
    """Whether the gates of a capability are described and fit its targets."""
    problems: list[str] = []
    kinds = {target.kind for target in item.targets}
    for gate in item.gates:
        if gate not in GATES:
            problems.append(f"{item.id}: the gate {gate} is not described")
    if len(set(item.gates)) != len(item.gates):
        problems.append(f"{item.id}: names a gate twice")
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
    gated = Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER in item.gates
    if gated != _governed_by_resource_policy(item):
        problems.append(
            f"{item.id}: the resource policy gate goes with, and only with, an action a "
            "resource policy governs on a target that can carry one"
        )
    return problems

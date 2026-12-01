"""Every AWS call the collector may make, and what it keeps of each answer.

``ALLOWLIST`` holds one ``OperationSpec`` per operation, keyed by the botocore
service name and the operation name. A spec says:

- which IAM actions authorize the call (``iam_actions``, checked against the
  vendored IAM service reference);
- which request parameters the call may carry and what each may hold
  (``parameters``): a fixed value, a value that matches a pattern, or the paging
  token and page size of the operation's paginator;
- which fields of the answer are kept (``keep``). Each kept field is named by its
  full path and has a ``LeafKind`` that says what its value may look like. A field
  that is not on the keep-list is never copied, so a field that a newer botocore
  adds is dropped too;
- which error codes mean that the thing asked for does not exist (``absent_codes``);
- whether the operation is paged, and the caps on paging;
- why nothing that is kept is a secret (``reason``).

``NOT_CALLED`` lists, by hand and with a reason for each, the IAM actions the
collector never needs and that read secrets, personal data or data-plane content.
``collector_policy`` builds the IAM policy that ships with ThreatCode
(``agentcore/data/collector-iam-policy.json``): an Allow of exactly the allowlist's
actions and a Deny of exactly the not-called actions, both on ``*``.

The IAM policy cannot say which parameters a call carries: the Filter of
``GetAccountAuthorizationDetails`` and the scope of each ``Get`` call are enforced
by the collector's own guard, which checks every request against
``OperationSpec.check_parameters`` before it is signed.

Paths. A path is a dotted list of member names as botocore spells them. A member
that is a list is written with ``[]``: ``runtimeEndpoints[].name`` is the ``name``
of every item of ``runtimeEndpoints``, and ``TableNames[]`` is every item of a list
of strings. A structure on the way to a kept leaf is written into the kept answer
whenever the answer holds it, even when none of its kept members is set, so that
"the block is present" survives redaction.
"""

from __future__ import annotations

import json
import re
import typing
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Final, Literal, TypeAlias

from threatcode.agentcore._data import read_bytes
from threatcode.exceptions import ThreatCodeError

MAX_PAGES: Final = 1000
"""Pages read per paged operation before the outcome is ``truncated``."""
MAX_ITEMS: Final = 10_000
"""Items kept per paged operation before the outcome is ``truncated``."""
MAX_PARAMETER_LENGTH: Final = 2048

IAM_PREFIX: Final[Mapping[str, str]] = MappingProxyType(
    {
        "bedrock-agentcore-control": "bedrock-agentcore",
        "dynamodb": "dynamodb",
        "ecr": "ecr",
        "iam": "iam",
        "lambda": "lambda",
        "s3": "s3",
        "secretsmanager": "secretsmanager",
        "sts": "sts",
    }
)
"""The IAM service prefix of each botocore service the collector calls."""

THROTTLING_CODES: Final = frozenset(
    {
        "Throttling",
        "ThrottlingException",
        "ThrottledException",
        "TooManyRequestsException",
        "RequestLimitExceeded",
        "RequestThrottled",
        "RequestThrottledException",
        "SlowDown",
    }
)
"""Error codes that mean the call was throttled, across the services called."""

DENIED_CODES: Final = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedException",
        "UnauthorizedOperation",
        "UnrecognizedClientException",
    }
)
"""Error codes that mean the caller may not make the call."""


MAX_SHOWN: Final = 80
"""The most characters of a text from a file or from AWS that a message quotes."""


def shown(text: object) -> str:
    """A text from a file or from AWS as a message of the collector quotes it.

    Every character that is not printable ASCII is written as its escape (``\\x1b``,
    ``\\n``, ``\\u202e``), so that no control character, terminal escape sequence or
    line break reaches a terminal or a log as itself, and the text is cut after
    ``MAX_SHOWN`` characters (review V1, W-6). Every message of the collector and of
    the snapshot loader that quotes such a text passes it through here.
    """
    raw = str(text)
    cut = raw[:MAX_SHOWN]
    escaped = "".join(
        character if " " <= character <= "~" else character.encode("unicode_escape").decode()
        for character in cut
    )
    return f"{escaped}..." if len(raw) > MAX_SHOWN else escaped


class AllowlistError(ThreatCodeError):
    """A request that the allowlist does not permit, or an allowlist that is malformed.

    The message names the operation and the parameter, never a value.
    """


class LeafKind(str, Enum):
    """What a kept value may look like. A value that does not fit is withheld."""

    ARN = "arn"
    """An ARN, of a bounded character set without spaces."""
    ID = "id"
    """An identifier, a name or a version chosen within a restricted character set:
    letters, digits and ``_+=,.@:/~$-``, without spaces or query characters."""
    ENUM = "enum"
    """A value of an enumeration of the model."""
    BOOL = "bool"
    INT = "int"
    NAME_IN_ARN = "name-in-arn"
    """A name that the model marks sensitive, kept only when the ARN in the same
    structure (``Keep.arn_sibling``) already ends with it."""
    PRESENCE = "presence"
    """Only whether the field is set: ``true`` when it is, left out when it is not.
    Its content is dropped."""
    POLICY_DOCUMENT = "policy-document"
    """An IAM or resource policy document, kept as a JSON object. Condition values
    under ``aws:Referer`` and ``aws:UserAgent``, which are used as shared secrets,
    are replaced."""
    CEDAR = "cedar"
    """A Cedar policy statement, kept as written."""
    ECR_IMAGE = "ecr-image"
    """The URI of an image in an Amazon ECR repository."""
    ENVIRONMENT = "environment"
    """A map of environment variable names to values (amendment A4 of the plan).

    The names are kept. A value is kept only when it equals exactly the name, the id
    or the ARN of a resource an agent can own, collected in the same run
    (``RESOURCE_NAMES``); the collector compares in memory, through keyed digests,
    before anything is written.
    Every other value is withheld, as the path of the map, a dot and the name. A map
    that holds a name that is not a plain identifier is withheld whole."""


TEXT_KINDS: Final = frozenset(
    {
        LeafKind.ARN,
        LeafKind.ID,
        LeafKind.ENUM,
        LeafKind.NAME_IN_ARN,
        LeafKind.CEDAR,
        LeafKind.ECR_IMAGE,
    }
)
"""The kinds whose value is a string in the model."""


@dataclass(frozen=True)
class Keep:
    """One kept field: its path in the answer and what its value may be."""

    path: str
    kind: LeafKind
    arn_sibling: str | None = None
    """For ``NAME_IN_ARN``: the member of the same structure that holds the ARN."""

    def __post_init__(self) -> None:
        if (self.kind is LeafKind.NAME_IN_ARN) != (self.arn_sibling is not None):
            raise AllowlistError(f"{self.path}: arn_sibling goes with NAME_IN_ARN and only it")


@dataclass(frozen=True)
class Leaf:
    kind: LeafKind
    arn_sibling: str | None = None


@dataclass(frozen=True)
class Struct:
    """A structure: the members kept, by name."""

    members: Mapping[str, Node]


@dataclass(frozen=True)
class ListOf:
    """A list whose every item is kept as ``item`` says."""

    item: Node


Node: TypeAlias = "Leaf | Struct | ListOf"


@dataclass(frozen=True)
class Fixed:
    """The parameter must be given and must hold exactly ``value``."""

    value: str | int | bool | tuple[str, ...]


@dataclass(frozen=True)
class Matching:
    """The parameter is a string that matches ``pattern`` in full."""

    pattern: str
    required: bool = True


@dataclass(frozen=True)
class Arn(Matching):
    """The parameter is an ARN that matches ``pattern`` in full and that lies in the run's
    scope (``Scope.refusal``): its partition is the run's, and so are its account and,
    where the ARN has one, its Region. ``owner`` is ``aws`` for an AWS managed policy,
    whose ARN names the account ``aws`` and no Region; else ``run``.

    Every parameter that holds an ARN is of this rule, and no plain ``Matching``
    pattern matches a text that starts with ``arn:``, so no ARN reaches a request
    without the check of its scope.
    """

    owner: Literal["run", "aws"] = "run"


@dataclass(frozen=True)
class Scope:
    """The partition, the Region and the account of one run.

    The account is the caller's, from ``GetCallerIdentity``; the Region is the one the
    command line names. A call that names an ARN of another partition, account or
    Region is not made: the collector reads one account and one Region per run.
    """

    partition: str
    region: str
    account: str

    def refusal(self, spec: OperationSpec, parameters: Mapping[str, object]) -> ScopeRefusal | None:
        """Why the call may not be made in this run (``another_partition``,
        ``another_account``, ``another_region``), or None when every ARN it carries is
        of the run's scope. The parameters must fit the spec already."""
        for name, rule in spec.parameters.items():
            value = parameters.get(name)
            if isinstance(rule, Arn) and isinstance(value, str):
                found = self.arn_refusal(rule, value)
                if found is not None:
                    return found
        return None

    def arn_refusal(self, rule: Arn, arn: str) -> ScopeRefusal | None:
        parts = arn.split(":", 5)
        if len(parts) != 6 or parts[0] != "arn":
            raise AllowlistError("a parameter of an ARN rule does not hold an ARN")
        _, partition, _, region, account, _ = parts
        if partition != self.partition:
            return "another_partition"
        if rule.owner == "aws":
            return None if account == "aws" and not region else "another_account"
        if account != self.account:
            return "another_account"
        if region != self.region:
            return "another_region"
        return None


ScopeRefusal = Literal["another_partition", "another_account", "another_region"]
SCOPE_REFUSALS: Final[tuple[str, ...]] = typing.get_args(ScopeRefusal)


@dataclass(frozen=True)
class PageToken:
    """The paging token of the operation's paginator, which the paginator sets."""


@dataclass(frozen=True)
class PageSize:
    """The page size of the operation's paginator.

    ``always``: the collector asks for pages of ``maximum`` on every request of the
    operation, and the guard refuses a request that does not carry the size. For an
    operation whose answer holds a value only when the request carries a parameter, as
    S3's ListBuckets holds the Region of each bucket only then; the page size is the
    one parameter that changes nothing of what the answer lists."""

    maximum: int = 1000
    always: bool = False


ParameterRule: TypeAlias = "Fixed | Matching | Arn | PageToken | PageSize"


def _split(path: str) -> list[tuple[str, bool]]:
    segments: list[tuple[str, bool]] = []
    for raw in path.split("."):
        name, listed = (raw[:-2], True) if raw.endswith("[]") else (raw, False)
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", name):
            raise AllowlistError(f"not a keep path: {path!r}")
        segments.append((name, listed))
    return segments


def compile_keep(keep: Iterable[Keep]) -> Struct:
    """The tree of kept members; raises when two entries overlap or conflict."""
    root: dict[str, object] = {}
    for entry in keep:
        segments = _split(entry.path)
        level = root
        for depth, (name, listed) in enumerate(segments):
            last = depth == len(segments) - 1
            slot = level.get(name)
            if last:
                if slot is not None:
                    raise AllowlistError(f"{entry.path}: kept twice or both a leaf and a block")
                level[name] = (listed, Leaf(entry.kind, entry.arn_sibling))
                continue
            if slot is None:
                slot = (listed, {})
                level[name] = slot
            if not isinstance(slot, tuple) or not isinstance(slot[1], dict) or slot[0] != listed:
                raise AllowlistError(f"{entry.path}: conflicts with another keep entry")
            level = slot[1]
    tree = _freeze(root)
    _check_siblings(tree, "")
    return tree


def _freeze(level: dict[str, object]) -> Struct:
    members: dict[str, Node] = {}
    for name, slot in level.items():
        if not isinstance(slot, tuple):
            raise TypeError(f"the keep-list slot {name} is not a (listed, inner) pair")
        listed, inner = slot
        node: Node = inner if isinstance(inner, Leaf) else _freeze(inner)
        members[name] = ListOf(node) if listed else node
    return Struct(MappingProxyType(members))


def _check_siblings(struct: Struct, where: str) -> None:
    for name, node in struct.members.items():
        inner = node.item if isinstance(node, ListOf) else node
        if isinstance(inner, Struct):
            _check_siblings(inner, f"{where}{name}.")
        elif isinstance(inner, Leaf) and inner.arn_sibling is not None:
            sibling = struct.members.get(inner.arn_sibling)
            if isinstance(node, ListOf) or sibling != Leaf(LeafKind.ARN):
                raise AllowlistError(
                    f"{where}{name}: its arn_sibling must be an ARN leaf of the same structure"
                )


def leaf_paths(tree: Struct, prefix: str = "") -> Iterator[tuple[str, Leaf]]:
    """Every kept leaf of a tree with its path, in the spelling of ``Keep.path``."""
    for name, node in tree.members.items():
        path = f"{prefix}{name}"
        if isinstance(node, ListOf):
            path += "[]"
            node = node.item
        if isinstance(node, Struct):
            yield from leaf_paths(node, f"{path}.")
        elif isinstance(node, Leaf):
            yield path, node
        else:  # pragma: no cover - compile_keep never nests a list in a list
            raise AllowlistError(f"{path}: a list of lists cannot be kept")


@dataclass(frozen=True)
class OperationSpec:
    """One operation the collector may call, and what it keeps of the answer."""

    service: str
    """The botocore service name, for example ``bedrock-agentcore-control``."""
    operation: str
    """The operation name as botocore's model spells it, for example ``GetAgentRuntime``."""
    iam_actions: tuple[str, ...]
    parameters: Mapping[str, ParameterRule]
    keep: tuple[Keep, ...]
    reason: str
    """Why nothing that is kept holds a secret, and what the answer is needed for."""
    absent_codes: frozenset[str] = frozenset()
    paginated: bool = False
    max_pages: int = MAX_PAGES
    max_items: int = MAX_ITEMS
    tree: Struct = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "tree", compile_keep(self.keep))
        object.__setattr__(self, "parameters", MappingProxyType(dict(self.parameters)))
        paging = [rule for rule in self.parameters.values() if isinstance(rule, PageToken)]
        if bool(paging) != self.paginated or len(paging) > 1:
            raise AllowlistError(f"{self.key}: a paged operation has exactly one page token")
        for name, rule in self.parameters.items():
            if isinstance(rule, Matching):
                re.compile(rule.pattern)
            elif isinstance(rule, PageSize) and not 0 < rule.maximum <= 1000:
                raise AllowlistError(f"{self.key}: the page size {name} is out of range")
            elif isinstance(rule, PageSize) and rule.always and not self.paginated:
                # The collector sends it through the paginator (``aws._Run.call``)
                raise AllowlistError(f"{self.key}: only a paged operation always sends {name}")

    @property
    def key(self) -> tuple[str, str]:
        return (self.service, self.operation)

    @property
    def page_size_sent(self) -> int | None:
        """The page size the collector asks for on every request (``PageSize.always``),
        or None when it leaves the size to AWS."""
        for rule in self.parameters.values():
            if isinstance(rule, PageSize) and rule.always:
                return rule.maximum
        return None

    @property
    def page_parameters(self) -> frozenset[str]:
        """The parameters that the paginator sets."""
        return frozenset(
            name
            for name, rule in self.parameters.items()
            if isinstance(rule, (PageToken, PageSize))
        )

    def check_parameters(
        self,
        parameters: Mapping[str, object],
        *,
        without: frozenset[str] = frozenset(),
        request: bool = False,
    ) -> None:
        """Raise ``AllowlistError`` unless the request parameters are allowed.

        Every parameter must be named by the spec, every ``Fixed`` and required
        ``Matching`` one must be present, and each value must fit its rule. The
        message names the parameter, never its value. ``without`` names parameters of
        the spec that must not be there, for a call not made because their value is not
        known (``snapshot.check_not_made``). ``request`` is for the parameters of a
        request as botocore sends it, paging included (the guard of
        ``collector.aws``): a page size the collector always sends must be there.
        """
        where = f"{self.service} {self.operation}"
        for name in parameters:
            if name not in self.parameters or name in without:
                raise AllowlistError(f"{where}: the parameter {shown(name)!r} is not allowed")
        for name, rule in self.parameters.items():
            if name in without:
                continue
            if name not in parameters:
                if (
                    isinstance(rule, Fixed)
                    or (isinstance(rule, Matching) and rule.required)
                    or (request and isinstance(rule, PageSize) and rule.always)
                ):
                    raise AllowlistError(f"{where}: the parameter {name!r} is required")
                continue
            if not _fits(rule, parameters[name]):
                raise AllowlistError(f"{where}: the value of {name!r} is not allowed")


def _fits(rule: ParameterRule, value: object) -> bool:
    if isinstance(rule, Fixed):
        if isinstance(rule.value, tuple):
            return isinstance(value, (list, tuple)) and tuple(value) == rule.value
        return type(value) is type(rule.value) and value == rule.value
    if isinstance(rule, Matching):
        return (
            isinstance(value, str)
            and len(value) <= MAX_PARAMETER_LENGTH
            and re.fullmatch(rule.pattern, value) is not None
        )
    if isinstance(rule, PageToken):
        return isinstance(value, str) and 0 < len(value) <= MAX_PARAMETER_LENGTH * 4
    return type(value) is int and 0 < value <= rule.maximum


# ---------------------------------------------------------------------------
# Patterns of the parameters
# ---------------------------------------------------------------------------

_PARTITION = r"aws(?:-[a-z]+)*"
_REGION = r"[a-z]{2}(?:-[a-z]+)+-[0-9]"
_ACCOUNT = r"[0-9]{12}"
AGENTCORE_ID: Final = r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}"
VERSION: Final = r"[0-9]{1,5}"
AGENTCORE_POLICY_ARN: Final = (
    rf"arn:{_PARTITION}:bedrock-agentcore:{_REGION}:{_ACCOUNT}:"
    rf"(?:runtime/{AGENTCORE_ID}(?:/runtime-endpoint/{AGENTCORE_ID})?|gateway/{AGENTCORE_ID})"
)
AWS_MANAGED_POLICY_ARN: Final = rf"arn:{_PARTITION}:iam::aws:policy/[A-Za-z0-9_+=,.@/-]{{1,1024}}"
POLICY_VERSION: Final = r"v[0-9]{1,5}"
SECRET_ARN: Final = (
    rf"arn:{_PARTITION}:secretsmanager:{_REGION}:{_ACCOUNT}:secret:[A-Za-z0-9/_+=.@-]{{1,512}}"
)
ECR_REPOSITORY: Final = r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
S3_BUCKET: Final = r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
DYNAMODB_TABLE_ARN: Final = (
    rf"arn:{_PARTITION}:dynamodb:{_REGION}:{_ACCOUNT}:table/[A-Za-z0-9_.-]{{3,255}}"
)
LAMBDA_FUNCTION_ARN: Final = (
    rf"arn:{_PARTITION}:lambda:{_REGION}:{_ACCOUNT}:function:[A-Za-z0-9_-]{{1,64}}"
    r"(?::(?:\$LATEST|[A-Za-z0-9_-]{1,128}))?"
)

# ---------------------------------------------------------------------------
# Keep-lists
# ---------------------------------------------------------------------------

A = LeafKind


def _keep(*entries: tuple[str, LeafKind], prefix: str = "") -> tuple[Keep, ...]:
    return tuple(Keep(f"{prefix}{path}", kind) for path, kind in entries)


def _jwt(prefix: str) -> tuple[Keep, ...]:
    """The custom JWT authorizer: which checks are configured, never their values.

    ``discoveryUrl`` is dropped (the analysis reads only that the block is set);
    the allowed audiences, clients, scopes and claims become presence only, since
    claim match values can be e-mail addresses or group names; ``advertisedScopeMapping``,
    the private endpoint (with its tags) and the certificates are dropped.
    """
    return _keep(
        ("allowedAudience", A.PRESENCE),
        ("allowedClients", A.PRESENCE),
        ("allowedScopes", A.PRESENCE),
        ("customClaims", A.PRESENCE),
        ("allowedWorkloadConfiguration", A.PRESENCE),
        prefix=f"{prefix}authorizerConfiguration.customJWTAuthorizer.",
    )


_AC = "bedrock-agentcore-control"
_PAGED: Final[Mapping[str, ParameterRule]] = MappingProxyType(
    {"nextToken": PageToken(), "maxResults": PageSize(100)}
)


def _ac(
    operation: str,
    keep: tuple[Keep, ...],
    reason: str,
    *,
    parameters: Mapping[str, ParameterRule] | None = None,
    paginated: bool = False,
    absent: frozenset[str] = frozenset(),
) -> OperationSpec:
    rules: dict[str, ParameterRule] = dict(_PAGED) if paginated else {}
    rules.update(parameters or {})
    return OperationSpec(
        service=_AC,
        operation=operation,
        iam_actions=(f"bedrock-agentcore:{operation}",),
        parameters=rules,
        keep=keep,
        reason=reason,
        absent_codes=absent,
        paginated=paginated,
    )


_NOT_FOUND: Final = frozenset({"ResourceNotFoundException"})
_H = "harness."

_SPECS: tuple[OperationSpec, ...] = (
    # --- STS and IAM ------------------------------------------------------
    OperationSpec(
        service="sts",
        operation="GetCallerIdentity",
        iam_actions=("sts:GetCallerIdentity",),
        parameters={},
        keep=(),
        reason=(
            "Refusing the root user and learning the partition and the account; the "
            "collector reads the answer before redaction and writes none of it."
        ),
    ),
    OperationSpec(
        service="iam",
        operation="GetAccountAuthorizationDetails",
        iam_actions=("iam:GetAccountAuthorizationDetails",),
        parameters={
            "Filter": Fixed(("Role", "LocalManagedPolicy")),
            "Marker": PageToken(),
            "MaxItems": PageSize(1000),
        },
        keep=_keep(
            ("RoleDetailList[].RoleName", A.ID),
            ("RoleDetailList[].Arn", A.ARN),
            ("RoleDetailList[].AssumeRolePolicyDocument", A.POLICY_DOCUMENT),
            ("RoleDetailList[].RolePolicyList[].PolicyName", A.ID),
            ("RoleDetailList[].RolePolicyList[].PolicyDocument", A.POLICY_DOCUMENT),
            ("RoleDetailList[].AttachedManagedPolicies[].PolicyArn", A.ARN),
            ("RoleDetailList[].PermissionsBoundary.PermissionsBoundaryType", A.ENUM),
            ("RoleDetailList[].PermissionsBoundary.PermissionsBoundaryArn", A.ARN),
            ("Policies[].PolicyName", A.ID),
            ("Policies[].Arn", A.ARN),
            ("Policies[].DefaultVersionId", A.ID),
            ("Policies[].PolicyVersionList[].VersionId", A.ID),
            ("Policies[].PolicyVersionList[].IsDefaultVersion", A.BOOL),
            ("Policies[].PolicyVersionList[].Document", A.POLICY_DOCUMENT),
        ),
        reason=(
            "Roles with their trust, inline and attached policies and boundaries, and the "
            "customer managed policies. The Filter is fixed to Role and LocalManagedPolicy, "
            "so users and groups are never asked for, and they are not on the keep-list. "
            "Descriptions, paths, tags, last-used data and instance profiles (whose roles "
            "carry descriptions and tags) are dropped."
        ),
        paginated=True,
    ),
    OperationSpec(
        service="iam",
        operation="GetPolicy",
        iam_actions=("iam:GetPolicy",),
        parameters={"PolicyArn": Arn(AWS_MANAGED_POLICY_ARN, owner="aws")},
        keep=_keep(("Policy.Arn", A.ARN), ("Policy.DefaultVersionId", A.ID)),
        reason="The default version of an AWS managed policy that is attached and not vendored.",
        # The code IAM sends is the ``code`` of the model's error shape, not its name
        # (``NoSuchEntityException``): botocore's ClientError carries the code
        absent_codes=frozenset({"NoSuchEntity"}),
    ),
    OperationSpec(
        service="iam",
        operation="GetPolicyVersion",
        iam_actions=("iam:GetPolicyVersion",),
        parameters={
            "PolicyArn": Arn(AWS_MANAGED_POLICY_ARN, owner="aws"),
            "VersionId": Matching(POLICY_VERSION),
        },
        keep=_keep(
            ("PolicyVersion.VersionId", A.ID),
            ("PolicyVersion.IsDefaultVersion", A.BOOL),
            ("PolicyVersion.Document", A.POLICY_DOCUMENT),
        ),
        reason="The document of an AWS managed policy, which AWS publishes.",
        absent_codes=frozenset({"NoSuchEntity"}),
    ),
    # --- AgentCore runtimes ----------------------------------------------
    _ac(
        "ListAgentRuntimes",
        _keep(
            ("agentRuntimes[].agentRuntimeArn", A.ARN),
            ("agentRuntimes[].agentRuntimeId", A.ID),
            ("agentRuntimes[].agentRuntimeVersion", A.ID),
            ("agentRuntimes[].agentRuntimeName", A.ID),
            ("agentRuntimes[].status", A.ENUM),
        ),
        "The runtimes of the Region. Descriptions are dropped.",
        paginated=True,
    ),
    _ac(
        "GetAgentRuntime",
        (
            *_keep(
                ("agentRuntimeArn", A.ARN),
                ("agentRuntimeName", A.ID),
                ("agentRuntimeId", A.ID),
                ("agentRuntimeVersion", A.ID),
                ("roleArn", A.ARN),
                ("networkConfiguration.networkMode", A.ENUM),
                ("status", A.ENUM),
                ("workloadIdentityDetails.workloadIdentityArn", A.ARN),
                ("agentRuntimeArtifact.containerConfiguration.containerUri", A.ECR_IMAGE),
                ("environmentVariables", A.ENVIRONMENT),
                ("agentRuntimeArtifact.codeConfiguration", A.PRESENCE),
                ("protocolConfiguration.serverProtocol", A.ENUM),
            ),
            *_jwt(""),
        ),
        (
            "A runtime version that an endpoint serves: its role, network mode, image, "
            "protocol and inbound authorizer. The raw answer carries the environment "
            "variables, which can hold secret values: their names are kept, and a value only "
            "when it equals the name, id or ARN of a resource an agent can own, collected "
            "in the same run, which the snapshot holds anyway; every other value is "
            "withheld in memory and the converter marks it unknown. Descriptions, failure "
            "reasons, lifecycle, hooks, file systems, request headers and the network's "
            "subnets and security groups are dropped."
        ),
        parameters={
            "agentRuntimeId": Matching(AGENTCORE_ID),
            "agentRuntimeVersion": Matching(VERSION),
        },
        absent=_NOT_FOUND,
    ),
    _ac(
        "ListAgentRuntimeEndpoints",
        (
            Keep("runtimeEndpoints[].name", A.NAME_IN_ARN, "agentRuntimeEndpointArn"),
            *_keep(
                ("runtimeEndpoints[].liveVersion", A.ID),
                ("runtimeEndpoints[].targetVersion", A.ID),
                ("runtimeEndpoints[].agentRuntimeEndpointArn", A.ARN),
                ("runtimeEndpoints[].agentRuntimeArn", A.ARN),
                ("runtimeEndpoints[].status", A.ENUM),
                ("runtimeEndpoints[].id", A.ID),
            ),
        ),
        (
            "The endpoints of a runtime and the versions they serve. The name, which the "
            "model marks sensitive, is kept only when the endpoint ARN beside it ends with "
            "it. Descriptions are dropped."
        ),
        parameters={"agentRuntimeId": Matching(AGENTCORE_ID)},
        paginated=True,
    ),
    _ac(
        "GetResourcePolicy",
        _keep(("policy", A.POLICY_DOCUMENT)),
        "The resource policy of a runtime, an endpoint or a gateway: a policy document.",
        parameters={"resourceArn": Arn(AGENTCORE_POLICY_ARN)},
        absent=_NOT_FOUND,
    ),
    # --- Harnesses --------------------------------------------------------
    _ac(
        "ListHarnesses",
        _keep(
            ("harnesses[].harnessId", A.ID),
            ("harnesses[].harnessName", A.ID),
            ("harnesses[].arn", A.ARN),
            ("harnesses[].status", A.ENUM),
            ("harnesses[].harnessVersion", A.ID),
        ),
        "The harnesses of the Region.",
        paginated=True,
    ),
    _ac(
        "GetHarness",
        (
            *_keep(
                (f"{_H}harnessId", A.ID),
                (f"{_H}harnessName", A.ID),
                (f"{_H}arn", A.ARN),
                (f"{_H}status", A.ENUM),
                (f"{_H}harnessVersion", A.ID),
                (f"{_H}executionRoleArn", A.ARN),
                (f"{_H}model.bedrockModelConfig.modelId", A.ID),
                (f"{_H}model.openAiModelConfig.modelId", A.ID),
                (f"{_H}model.openAiModelConfig.apiKeyArn", A.ARN),
                (f"{_H}model.geminiModelConfig.modelId", A.ID),
                (f"{_H}model.geminiModelConfig.apiKeyArn", A.ARN),
                (f"{_H}model.liteLlmModelConfig.modelId", A.ID),
                (f"{_H}model.liteLlmModelConfig.apiKeyArn", A.ARN),
                (f"{_H}tools[].type", A.ENUM),
                (f"{_H}tools[].config.remoteMcp.outboundAuth.awsIam.service", A.ID),
                (f"{_H}tools[].config.remoteMcp.outboundAuth.none", A.PRESENCE),
                (f"{_H}tools[].config.agentCoreBrowser.browserArn", A.ARN),
                (f"{_H}tools[].config.agentCoreGateway.gatewayArn", A.ARN),
                (f"{_H}tools[].config.agentCoreGateway.outboundAuth.awsIam", A.PRESENCE),
                (f"{_H}tools[].config.agentCoreGateway.outboundAuth.none", A.PRESENCE),
                (f"{_H}tools[].config.agentCoreGateway.outboundAuth.oauth.providerArn", A.ARN),
                (f"{_H}tools[].config.agentCoreGateway.outboundAuth.oauth.grantType", A.ENUM),
                (f"{_H}tools[].config.inlineFunction", A.PRESENCE),
                (f"{_H}tools[].config.agentCoreCodeInterpreter.codeInterpreterArn", A.ARN),
                (f"{_H}environment.agentCoreRuntimeEnvironment.agentRuntimeArn", A.ARN),
                (
                    f"{_H}environment.agentCoreRuntimeEnvironment.networkConfiguration.networkMode",
                    A.ENUM,
                ),
                (f"{_H}environmentArtifact.containerConfiguration.containerUri", A.ECR_IMAGE),
                (f"{_H}environmentVariables", A.ENVIRONMENT),
                (f"{_H}memory.agentCoreMemoryConfiguration.arn", A.ARN),
                (f"{_H}memory.managedMemoryConfiguration.arn", A.ARN),
                (f"{_H}memory.managedMemoryConfiguration.encryptionKeyArn", A.ARN),
                (f"{_H}memory.disabled", A.PRESENCE),
            ),
            *_jwt(_H),
        ),
        (
            "A harness: its role, model provider and credential, tool kinds with the "
            "browsers, gateways and interpreters they name, memory, network mode, image "
            "and inbound authorizer. The raw answer carries the environment variables, of "
            "which the names are kept and a value only when it equals the name, id or ARN of "
            "a resource an agent can own, collected in the same run. The system prompt, "
            "remote MCP URLs and headers, OAuth custom parameters and inline function "
            "schemas are not on the keep-list. Also dropped: the model "
            "API base URLs and additional parameters, tool names, skills (git URLs and "
            "user names), the summarization prompt, the memory actor id and hooks."
        ),
        parameters={
            "harnessId": Matching(AGENTCORE_ID),
            "harnessVersion": Matching(VERSION, required=False),
        },
        absent=_NOT_FOUND,
    ),
    # --- Gateways ---------------------------------------------------------
    _ac(
        "ListGateways",
        _keep(
            ("items[].gatewayId", A.ID),
            ("items[].name", A.ID),
            ("items[].status", A.ENUM),
            ("items[].authorizerType", A.ENUM),
            ("items[].protocolType", A.ENUM),
        ),
        "The gateways of the Region. Descriptions are dropped.",
        paginated=True,
    ),
    _ac(
        "GetGateway",
        (
            *_keep(
                ("gatewayArn", A.ARN),
                ("gatewayId", A.ID),
                ("name", A.ID),
                ("status", A.ENUM),
                ("roleArn", A.ARN),
                ("protocolType", A.ENUM),
                ("authorizerType", A.ENUM),
                ("kmsKeyArn", A.ARN),
                ("policyEngineConfiguration.arn", A.ARN),
                ("policyEngineConfiguration.mode", A.ENUM),
                ("workloadIdentityDetails.workloadIdentityArn", A.ARN),
                ("exceptionLevel", A.ENUM),
            ),
            *_jwt(""),
        ),
        (
            "A gateway: its role, inbound authorizer, policy engine and mode, KMS key and "
            "exception level. Descriptions, MCP instructions, status reasons, the gateway "
            "URL, interceptors, transforms and domain overrides are dropped."
        ),
        parameters={"gatewayIdentifier": Matching(AGENTCORE_ID)},
        absent=_NOT_FOUND,
    ),
    _ac(
        "ListGatewayTargets",
        _keep(
            ("items[].targetId", A.ID),
            ("items[].status", A.ENUM),
            ("items[].targetType", A.ENUM),
        ),
        (
            "The targets of a gateway. The names (marked sensitive), descriptions and "
            "authorizationData (an OAuth authorization URL and a user id) are dropped."
        ),
        parameters={"gatewayIdentifier": Matching(AGENTCORE_ID)},
        paginated=True,
        absent=_NOT_FOUND,
    ),
    _ac(
        "GetGatewayTarget",
        _keep(
            ("gatewayArn", A.ARN),
            ("targetId", A.ID),
            ("status", A.ENUM),
            ("targetConfiguration.mcp.openApiSchema", A.PRESENCE),
            ("targetConfiguration.mcp.smithyModel", A.PRESENCE),
            ("targetConfiguration.mcp.lambda.lambdaArn", A.ARN),
            ("targetConfiguration.mcp.mcpServer", A.PRESENCE),
            ("targetConfiguration.mcp.apiGateway", A.PRESENCE),
            ("targetConfiguration.mcp.connector", A.PRESENCE),
            ("targetConfiguration.http.agentcoreRuntime.arn", A.ARN),
            ("targetConfiguration.http.agentcoreRuntime.qualifier", A.ID),
            ("targetConfiguration.http.passthrough", A.PRESENCE),
            ("targetConfiguration.http.connector", A.PRESENCE),
            ("targetConfiguration.inference.connector", A.PRESENCE),
            ("targetConfiguration.inference.provider", A.PRESENCE),
            ("credentialProviderConfigurations[].credentialProviderType", A.ENUM),
            (
                "credentialProviderConfigurations[].credentialProvider"
                ".oauthCredentialProvider.providerArn",
                A.ARN,
            ),
            (
                "credentialProviderConfigurations[].credentialProvider"
                ".oauthCredentialProvider.grantType",
                A.ENUM,
            ),
            (
                "credentialProviderConfigurations[].credentialProvider"
                ".apiKeyCredentialProvider.providerArn",
                A.ARN,
            ),
            (
                "credentialProviderConfigurations[].credentialProvider"
                ".apiKeyCredentialProvider.credentialLocation",
                A.ENUM,
            ),
            (
                "credentialProviderConfigurations[].credentialProvider"
                ".iamCredentialProvider.service",
                A.ID,
            ),
        ),
        (
            "A gateway target: its kind, the Lambda function or runtime it calls, and the "
            "kind and ARN of its credential provider. The botocore model does not mark "
            "authorizationData sensitive, but it is dropped like every field not kept. "
            "Dropped: inline schemas and tool definitions, endpoints (whose paths and query "
            "strings can carry tokens), static query parameters, OAuth scopes, custom "
            "parameters and return URLs, API key parameter names and prefixes, connector "
            "parameter values, names and descriptions."
        ),
        parameters={
            "gatewayIdentifier": Matching(AGENTCORE_ID),
            "targetId": Matching(AGENTCORE_ID),
        },
        absent=_NOT_FOUND,
    ),
    # --- Code interpreters and browsers -----------------------------------
    _ac(
        "ListCodeInterpreters",
        _keep(
            ("codeInterpreterSummaries[].codeInterpreterId", A.ID),
            ("codeInterpreterSummaries[].codeInterpreterArn", A.ARN),
            ("codeInterpreterSummaries[].name", A.ID),
            ("codeInterpreterSummaries[].status", A.ENUM),
        ),
        "The custom code interpreters of the Region. Descriptions are dropped.",
        parameters={"type": Fixed("CUSTOM")},
        paginated=True,
    ),
    _ac(
        "GetCodeInterpreter",
        _keep(
            ("codeInterpreterId", A.ID),
            ("codeInterpreterArn", A.ARN),
            ("name", A.ID),
            ("executionRoleArn", A.ARN),
            ("networkConfiguration.networkMode", A.ENUM),
            ("status", A.ENUM),
        ),
        (
            "A code interpreter: its role and network mode. Descriptions, certificates, "
            "file systems and failure reasons are dropped."
        ),
        parameters={"codeInterpreterId": Matching(AGENTCORE_ID)},
        absent=_NOT_FOUND,
    ),
    _ac(
        "ListBrowsers",
        _keep(
            ("browserSummaries[].browserId", A.ID),
            ("browserSummaries[].browserArn", A.ARN),
            ("browserSummaries[].name", A.ID),
            ("browserSummaries[].status", A.ENUM),
        ),
        "The custom browsers of the Region. Descriptions are dropped.",
        parameters={"type": Fixed("CUSTOM")},
        paginated=True,
    ),
    _ac(
        "GetBrowser",
        _keep(
            ("browserId", A.ID),
            ("browserArn", A.ARN),
            ("name", A.ID),
            ("executionRoleArn", A.ARN),
            ("networkConfiguration.networkMode", A.ENUM),
            ("status", A.ENUM),
        ),
        (
            "A browser: its role and network mode. Descriptions, recording locations, "
            "enterprise policies, certificates, file systems and failure reasons are dropped."
        ),
        parameters={"browserId": Matching(AGENTCORE_ID)},
        absent=_NOT_FOUND,
    ),
    # --- Memories ---------------------------------------------------------
    _ac(
        "ListMemories",
        _keep(("memories[].arn", A.ARN), ("memories[].id", A.ID), ("memories[].status", A.ENUM)),
        "The memories of the Region.",
        paginated=True,
    ),
    _ac(
        "GetMemory",
        _keep(
            ("memory.arn", A.ARN),
            ("memory.id", A.ID),
            ("memory.name", A.ID),
            ("memory.encryptionKeyArn", A.ARN),
            ("memory.memoryExecutionRoleArn", A.ARN),
            ("memory.status", A.ENUM),
        ),
        (
            "A memory: its name, KMS key and execution role. The name, which the model "
            "does not mark sensitive and which the id begins with, is what an agent's "
            "configuration names its own memory by. The strategies, which hold prompts "
            "and extraction instructions, the description and failure reasons are dropped."
        ),
        parameters={"memoryId": Matching(AGENTCORE_ID)},
        absent=_NOT_FOUND,
    ),
    # --- Policy engines ---------------------------------------------------
    _ac(
        "ListPolicyEngines",
        _keep(
            ("policyEngines[].policyEngineId", A.ID),
            ("policyEngines[].policyEngineArn", A.ARN),
            ("policyEngines[].status", A.ENUM),
            ("policyEngines[].encryptionKeyArn", A.ARN),
        ),
        "The policy engines of the Region. Names, descriptions and status reasons are dropped.",
        paginated=True,
    ),
    _ac(
        "GetPolicyEngine",
        _keep(
            ("policyEngineId", A.ID),
            ("policyEngineArn", A.ARN),
            ("status", A.ENUM),
            ("encryptionKeyArn", A.ARN),
        ),
        "A policy engine and its KMS key. Names, descriptions and status reasons are dropped.",
        parameters={"policyEngineId": Matching(AGENTCORE_ID)},
        absent=_NOT_FOUND,
    ),
    _ac(
        "ListPolicies",
        _keep(
            ("policies[].policyId", A.ID),
            ("policies[].policyEngineId", A.ID),
            ("policies[].policyArn", A.ARN),
            ("policies[].status", A.ENUM),
            ("policies[].enforcementMode", A.ENUM),
            ("policies[].definition.cedar.statement", A.CEDAR),
            ("policies[].definition.policy.statement", A.CEDAR),
            ("policies[].definition.policyGeneration", A.PRESENCE),
        ),
        (
            "The Cedar policies of an engine, whose text decides the permit-all rule; the "
            "list carries the definition, so no Get call is needed. Cedar text is "
            "configuration a person writes and is kept as written. Names, descriptions and "
            "status reasons are dropped."
        ),
        parameters={"policyEngineId": Matching(AGENTCORE_ID)},
        paginated=True,
        absent=_NOT_FOUND,
    ),
    # --- Identities -------------------------------------------------------
    _ac(
        "ListWorkloadIdentities",
        _keep(
            ("workloadIdentities[].name", A.ID),
            ("workloadIdentities[].workloadIdentityArn", A.ARN),
        ),
        "Workload identities, by name and ARN; no Get call, names are enough.",
        paginated=True,
    ),
    _ac(
        "ListOauth2CredentialProviders",
        _keep(
            ("credentialProviders[].name", A.ID),
            ("credentialProviders[].credentialProviderVendor", A.ENUM),
            ("credentialProviders[].credentialProviderArn", A.ARN),
        ),
        "OAuth2 credential providers, by name, vendor and ARN; no Get call.",
        paginated=True,
    ),
    _ac(
        "ListApiKeyCredentialProviders",
        _keep(
            ("credentialProviders[].name", A.ID),
            ("credentialProviders[].credentialProviderArn", A.ARN),
        ),
        "API key credential providers, by name and ARN; no Get call.",
        paginated=True,
    ),
    # --- Targets in other services ----------------------------------------
    OperationSpec(
        service="secretsmanager",
        operation="ListSecrets",
        iam_actions=("secretsmanager:ListSecrets",),
        parameters={"NextToken": PageToken(), "MaxResults": PageSize(100)},
        keep=_keep(
            ("SecretList[].ARN", A.ARN),
            ("SecretList[].Name", A.ID),
            ("SecretList[].KmsKeyId", A.ID),
        ),
        reason=(
            "Secret metadata only, never a value. Descriptions, tags, rotation settings "
            "and external rotation metadata are dropped."
        ),
        paginated=True,
    ),
    OperationSpec(
        service="secretsmanager",
        operation="GetResourcePolicy",
        iam_actions=("secretsmanager:GetResourcePolicy",),
        parameters={"SecretId": Arn(SECRET_ARN)},
        keep=_keep(("ARN", A.ARN), ("ResourcePolicy", A.POLICY_DOCUMENT)),
        reason="The resource policy of a secret: a policy document.",
        absent_codes=_NOT_FOUND,
    ),
    OperationSpec(
        service="ecr",
        operation="DescribeRepositories",
        iam_actions=("ecr:DescribeRepositories",),
        parameters={"nextToken": PageToken(), "maxResults": PageSize(1000)},
        keep=_keep(
            ("repositories[].repositoryArn", A.ARN),
            ("repositories[].repositoryName", A.ID),
        ),
        reason="Repository names and ARNs; URIs, encryption and scanning settings are dropped.",
        paginated=True,
    ),
    OperationSpec(
        service="ecr",
        operation="GetRepositoryPolicy",
        iam_actions=("ecr:GetRepositoryPolicy",),
        parameters={"repositoryName": Matching(ECR_REPOSITORY)},
        keep=_keep(("repositoryName", A.ID), ("policyText", A.POLICY_DOCUMENT)),
        reason="The policy of a repository: a policy document.",
        absent_codes=frozenset(
            {"RepositoryNotFoundException", "RepositoryPolicyNotFoundException"}
        ),
    ),
    OperationSpec(
        service="s3",
        operation="ListBuckets",
        iam_actions=("s3:ListAllMyBuckets",),
        # S3 answers the Region of each bucket only to a request that carries a parameter
        # (botocore's model of Bucket.BucketRegion), and the policy of a bucket is read
        # in its own Region: the page size is sent on every request. Not the Region
        # filter: an agent's role can reach a bucket of any Region
        parameters={"ContinuationToken": PageToken(), "MaxBuckets": PageSize(1000, always=True)},
        keep=_keep(("Buckets[].Name", A.ID), ("Buckets[].BucketRegion", A.ID)),
        reason="Bucket names and Regions. The owner, whose display name is a person, is dropped.",
        paginated=True,
    ),
    OperationSpec(
        service="s3",
        operation="GetBucketPolicy",
        iam_actions=("s3:GetBucketPolicy",),
        parameters={"Bucket": Matching(S3_BUCKET)},
        keep=_keep(("Policy", A.POLICY_DOCUMENT)),
        reason="The policy of a bucket: a policy document.",
        absent_codes=frozenset({"NoSuchBucketPolicy", "NoSuchBucket"}),
    ),
    OperationSpec(
        service="dynamodb",
        operation="ListTables",
        iam_actions=("dynamodb:ListTables",),
        parameters={"ExclusiveStartTableName": PageToken(), "Limit": PageSize(100)},
        keep=_keep(("TableNames[]", A.ID)),
        reason="Table names; the converter builds each ARN from the name, Region and account.",
        paginated=True,
    ),
    OperationSpec(
        service="dynamodb",
        operation="GetResourcePolicy",
        iam_actions=("dynamodb:GetResourcePolicy",),
        parameters={"ResourceArn": Arn(DYNAMODB_TABLE_ARN)},
        keep=_keep(("Policy", A.POLICY_DOCUMENT)),
        reason="The resource policy of a table: a policy document.",
        absent_codes=frozenset({"PolicyNotFoundException", "ResourceNotFoundException"}),
    ),
    OperationSpec(
        service="lambda",
        operation="GetFunctionConfiguration",
        iam_actions=("lambda:GetFunctionConfiguration",),
        parameters={"FunctionName": Arn(LAMBDA_FUNCTION_ARN)},
        keep=_keep(
            ("FunctionArn", A.ARN),
            ("FunctionName", A.ID),
            ("Role", A.ARN),
            ("Environment.Variables", A.ENVIRONMENT),
        ),
        reason=(
            "The role of a Lambda function that a gateway target names. The raw answer "
            "carries the environment variables, which can hold secret values, and the "
            "image command and entry point. The ARN, name and role are kept, and of the "
            "environment the names and a value only when it equals the name, id or ARN of a "
            "resource an agent can own, collected in the same run; the rest is dropped in "
            "memory."
        ),
        absent_codes=_NOT_FOUND,
    ),
)

ALLOWLIST: Final[Mapping[tuple[str, str], OperationSpec]] = MappingProxyType(
    {spec.key: spec for spec in _SPECS}
)
"""Every operation the collector may call, by (botocore service, operation)."""

if len(ALLOWLIST) != len(_SPECS):  # pragma: no cover - a mistake in the table above
    raise AllowlistError("an operation is listed twice in the allowlist")

SECRET_BEARING: Final = frozenset(
    {
        (_AC, "GetAgentRuntime"),
        (_AC, "GetHarness"),
        ("lambda", "GetFunctionConfiguration"),
    }
)
"""The operations whose raw answer can carry secret values, all dropped in memory.

Each returns an environment map, kept only as ``LeafKind.ENVIRONMENT`` says."""

_ENVIRONMENT_KEPT: Final = (
    "The names of the environment variables, and a value only when it equals exactly "
    "the name, the id or the ARN of a resource an agent can own, collected in the same "
    "run (ENVIRONMENT), which the snapshot holds already; every other value is withheld in memory."
)

KEPT_SENSITIVE: Final[Mapping[tuple[str, str, str], str]] = MappingProxyType(
    {
        (_AC, "ListAgentRuntimeEndpoints", "runtimeEndpoints[].name"): (
            "The endpoint name, which the endpoint ARN in the same item ends with; kept "
            "only when it does (NAME_IN_ARN), so it reveals nothing the ARN does not."
        ),
        (_AC, "GetAgentRuntime", "environmentVariables"): _ENVIRONMENT_KEPT,
        (_AC, "GetHarness", "harness.environmentVariables"): _ENVIRONMENT_KEPT,
        ("lambda", "GetFunctionConfiguration", "Environment.Variables"): _ENVIRONMENT_KEPT,
    }
)
"""Members the botocore model marks sensitive that are kept anyway, with the reason.

Each is a ``NAME_IN_ARN`` leaf or an ``ENVIRONMENT`` map."""

RESOURCE_NAMES: Final[Mapping[tuple[str, str], frozenset[str]]] = MappingProxyType(
    {
        key: frozenset(paths)
        for key, paths in {
            (_AC, "ListCodeInterpreters"): (
                "codeInterpreterSummaries[].codeInterpreterId",
                "codeInterpreterSummaries[].codeInterpreterArn",
                "codeInterpreterSummaries[].name",
            ),
            (_AC, "GetCodeInterpreter"): ("codeInterpreterId", "codeInterpreterArn", "name"),
            (_AC, "ListBrowsers"): (
                "browserSummaries[].browserId",
                "browserSummaries[].browserArn",
                "browserSummaries[].name",
            ),
            (_AC, "GetBrowser"): ("browserId", "browserArn", "name"),
            (_AC, "ListMemories"): ("memories[].arn", "memories[].id"),
            (_AC, "GetMemory"): ("memory.arn", "memory.id", "memory.name"),
            (_AC, "ListPolicyEngines"): (
                "policyEngines[].policyEngineId",
                "policyEngines[].policyEngineArn",
            ),
            (_AC, "GetPolicyEngine"): ("policyEngineId", "policyEngineArn"),
            (_AC, "ListPolicies"): ("policies[].policyId", "policies[].policyArn"),
            (_AC, "ListWorkloadIdentities"): (
                "workloadIdentities[].name",
                "workloadIdentities[].workloadIdentityArn",
            ),
            (_AC, "ListOauth2CredentialProviders"): (
                "credentialProviders[].name",
                "credentialProviders[].credentialProviderArn",
            ),
            (_AC, "ListApiKeyCredentialProviders"): (
                "credentialProviders[].name",
                "credentialProviders[].credentialProviderArn",
            ),
            ("secretsmanager", "ListSecrets"): ("SecretList[].ARN", "SecretList[].Name"),
            ("ecr", "DescribeRepositories"): (
                "repositories[].repositoryArn",
                "repositories[].repositoryName",
            ),
            ("s3", "ListBuckets"): ("Buckets[].Name",),
            ("dynamodb", "ListTables"): ("TableNames[]",),
            ("lambda", "GetFunctionConfiguration"): ("FunctionArn", "FunctionName"),
        }.items()
    }
)
"""The kept paths of each operation that hold the name, the id or the ARN of a resource
of a kind the analysis can take as an agent's own (``access.own_targets``): a target of
the capability catalog that is no runtime, harness or gateway (``NOT_OWNED_KINDS``)
and no IAM role. An environment value is kept only when it equals one of them (or an
ARN the collector builds from one: a bucket's, a table's), since only such a value can
change what the analysis reports; ``NAMES_NEVER_KEPT`` says why the others do not
count. Versions, Regions, model ids, qualifiers, roles that a resource names and policy
version ids are no names of a resource collected either, so a value equal to one of
them is withheld.

What a kept value discloses: that the variable holds that resource's name, id or ARN.
A secret value that happens to equal one is written."""

NAMES_NEVER_KEPT: Final[Mapping[tuple[str, str], str]] = MappingProxyType(
    {
        ("iam", "GetAccountAuthorizationDetails"): (
            "Roles and IAM policies: the analysis binds an agent to its role by the role's "
            "ARN, never by an environment value, and a policy is no target."
        ),
        ("iam", "GetPolicy"): "An AWS managed policy is no target.",
        **{
            (_AC, operation): (
                "Runtimes, their endpoints, harnesses, gateways and their targets are never "
                "another agent's own (access.NOT_OWNED_KINDS), however an agent names them."
            )
            for operation in (
                "ListAgentRuntimes",
                "GetAgentRuntime",
                "ListAgentRuntimeEndpoints",
                "ListHarnesses",
                "GetHarness",
                "ListGateways",
                "GetGateway",
                "ListGatewayTargets",
                "GetGatewayTarget",
            )
        },
    }
)
"""The operations that collect a resource by name, id or ARN whose names never make an
environment value kept, with the reason."""

_ROLE_ARNS: Final[Mapping[tuple[str, str], tuple[str, ...]]] = MappingProxyType(
    {
        ("iam", "GetAccountAuthorizationDetails"): (
            "RoleDetailList[].RoleName",
            "RoleDetailList[].Arn",
            "RoleDetailList[].AttachedManagedPolicies[].PolicyArn",
            "RoleDetailList[].PermissionsBoundary.PermissionsBoundaryArn",
            "Policies[].Arn",
            "Policies[].DefaultVersionId",
            "Policies[].PolicyVersionList[].VersionId",
            "Policies[].PolicyVersionList[].IsDefaultVersion",
        ),
        ("iam", "GetPolicy"): ("Policy.DefaultVersionId",),
        (_AC, "GetAgentRuntime"): ("roleArn",),
        (_AC, "GetHarness"): (f"{_H}executionRoleArn",),
        (_AC, "GetGateway"): ("roleArn",),
        (_AC, "GetCodeInterpreter"): ("executionRoleArn",),
        (_AC, "GetBrowser"): ("executionRoleArn",),
        (_AC, "GetMemory"): ("memory.memoryExecutionRoleArn",),
        ("lambda", "GetFunctionConfiguration"): ("Role",),
    }
)


_LISTED: Final[Mapping[tuple[str, str], tuple[str, ...]]] = MappingProxyType(
    {
        (_AC, "ListAgentRuntimes"): (
            "agentRuntimes[].agentRuntimeName",
            "agentRuntimes[].agentRuntimeId",
        ),
        (_AC, "ListHarnesses"): ("harnesses[].harnessName", "harnesses[].harnessId"),
        (_AC, "ListGateways"): ("items[].name", "items[].gatewayId"),
        (_AC, "ListGatewayTargets"): ("items[].targetId",),
        (_AC, "ListAgentRuntimeEndpoints"): (
            "runtimeEndpoints[].liveVersion",
            "runtimeEndpoints[].targetVersion",
        ),
        (_AC, "ListPolicies"): ("policies[].policyId",),
        (_AC, "ListCodeInterpreters"): (
            "codeInterpreterSummaries[].name",
            "codeInterpreterSummaries[].codeInterpreterId",
        ),
        (_AC, "ListBrowsers"): ("browserSummaries[].name", "browserSummaries[].browserId"),
        (_AC, "ListMemories"): ("memories[].id",),
        (_AC, "ListPolicyEngines"): ("policyEngines[].policyEngineId",),
        (_AC, "ListWorkloadIdentities"): ("workloadIdentities[].name",),
        (_AC, "ListOauth2CredentialProviders"): ("credentialProviders[].name",),
        (_AC, "ListApiKeyCredentialProviders"): ("credentialProviders[].name",),
        ("secretsmanager", "ListSecrets"): ("SecretList[].Name", "SecretList[].ARN"),
        ("ecr", "DescribeRepositories"): ("repositories[].repositoryName",),
        ("s3", "ListBuckets"): ("Buckets[].Name",),
        ("dynamodb", "ListTables"): ("TableNames[]",),
    }
)
"""The identifiers by which a listing names each resource, as the converter writes it,
and the versions the endpoints of a runtime serve, by which it reads the runtime."""


def _naming() -> Mapping[tuple[str, str], frozenset[str]]:
    found: dict[tuple[str, str], set[str]] = {
        key: set(paths) for table in (_ROLE_ARNS, _LISTED) for key, paths in table.items()
    }
    for spec in _SPECS:
        for path, leaf in leaf_paths(spec.tree):
            if leaf.kind in (LeafKind.POLICY_DOCUMENT, LeafKind.CEDAR):
                found.setdefault(spec.key, set()).add(path)
    return MappingProxyType({key: frozenset(paths) for key, paths in found.items()})


NAMING: Final[Mapping[tuple[str, str], frozenset[str]]] = _naming()
"""The needed values that the converter states a gap for at the place it writes them:
every policy document and Cedar statement, what names a role and its policies in the read
of IAM (the role's name and ARN, an attached policy's ARN, the boundary, the ARN and
default version of a customer managed policy), the execution role each entry and target
names, and the identifiers by which a listing names each resource it lists. For every
other needed value the converter states one gap per withheld value of an answer."""

_STATE: Final = "the analysis does not read the state of a resource (creating, ready, failed)"
_ECHO: Final = "the converter writes the value the listing or the call's own parameter gives"
_UNREAD: Final = "no part of the analysis reads it"

NOT_NEEDED: Final[Mapping[tuple[str, str], Mapping[str, str]]] = MappingProxyType(
    {
        key: MappingProxyType(paths)
        for key, paths in {
            ("iam", "GetAccountAuthorizationDetails"): {
                "RoleDetailList[].PermissionsBoundary.PermissionsBoundaryType": (
                    "the boundary is read by its ARN; its type is always Policy"
                ),
            },
            (_AC, "ListAgentRuntimes"): {
                "agentRuntimes[].agentRuntimeVersion": (
                    "the versions read are those the endpoints serve, never the latest"
                ),
                "agentRuntimes[].status": _STATE,
            },
            (_AC, "GetAgentRuntime"): {"agentRuntimeVersion": _ECHO, "status": _STATE},
            (_AC, "ListAgentRuntimeEndpoints"): {"runtimeEndpoints[].status": _STATE},
            (_AC, "ListHarnesses"): {
                "harnesses[].status": _STATE,
                "harnesses[].harnessVersion": _UNREAD,
            },
            (_AC, "GetHarness"): {
                f"{_H}status": _STATE,
                f"{_H}harnessVersion": _UNREAD,
                **{
                    f"{_H}model.{config}.modelId": (
                        "the model a harness calls is not a resource of the account that the "
                        "analysis follows"
                    )
                    for config in (
                        "bedrockModelConfig",
                        "openAiModelConfig",
                        "geminiModelConfig",
                        "liteLlmModelConfig",
                    )
                },
                **{
                    f"{_H}model.{config}.apiKeyArn": _UNREAD
                    for config in ("openAiModelConfig", "geminiModelConfig", "liteLlmModelConfig")
                },
            },
            (_AC, "ListGateways"): {"items[].status": _STATE},
            (_AC, "GetGateway"): {"status": _STATE},
            (_AC, "ListGatewayTargets"): {
                "items[].status": _STATE,
                "items[].targetType": "the converter reads the kind of a target from its read",
            },
            (_AC, "GetGatewayTarget"): {"status": _STATE},
            (_AC, "ListCodeInterpreters"): {"codeInterpreterSummaries[].status": _STATE},
            (_AC, "GetCodeInterpreter"): {"status": _STATE},
            (_AC, "ListBrowsers"): {"browserSummaries[].status": _STATE},
            (_AC, "GetBrowser"): {"status": _STATE},
            (_AC, "ListMemories"): {"memories[].status": _STATE},
            (_AC, "GetMemory"): {"memory.status": _STATE},
            (_AC, "ListPolicyEngines"): {"policyEngines[].status": _STATE},
            (_AC, "GetPolicyEngine"): {"status": _STATE},
            (_AC, "ListPolicies"): {"policies[].status": _STATE},
            (_AC, "ListOauth2CredentialProviders"): {
                "credentialProviders[].credentialProviderVendor": _UNREAD,
            },
        }.items()
    }
)
"""The kept values whose withholding changes no finding, each with the reason: a value
withheld here leaves the collection complete (``tests/test_collector/test_follow_ups.py``
holds that withholding one changes no finding). Every other kept value is needed."""


def _needed() -> Mapping[tuple[str, str], frozenset[str]]:
    found: dict[tuple[str, str], frozenset[str]] = {}
    for spec in _SPECS:
        exempt = NOT_NEEDED.get(spec.key, {})
        paths = frozenset(path for path, _ in leaf_paths(spec.tree) if path not in exempt)
        if paths:
            found[spec.key] = paths
    return MappingProxyType(found)


NEEDED: Final[Mapping[tuple[str, str], frozenset[str]]] = _needed()
"""The kept values the analysis cannot do without, by keep path: every kept value but
those of ``NOT_NEEDED``, so that a field added to a keep-list is needed until a review
says otherwise. Among them are every value a later read is derived from
(``FOLLOW_UPS``) and the values that ``NAMING`` lists.

When redaction withholds one of them (AWS answered a value that does not fit its kind),
the collection is incomplete, as for a read that was denied: ``needed_withheld``. A value
of an environment map is withheld by design and is not needed (the map as a whole is):
it stays unknown at its place, which the analysis reads as unknown."""


@dataclass(frozen=True)
class FollowUp:
    """A later read whose parameter is a value of an earlier answer."""

    service: str
    operation: str
    parameter: str


_FOLLOW_UPS: Final[dict[tuple[str, str], dict[str, tuple[FollowUp, ...]]]] = {
    ("iam", "GetAccountAuthorizationDetails"): {
        "RoleDetailList[].AttachedManagedPolicies[].PolicyArn": (
            FollowUp("iam", "GetPolicy", "PolicyArn"),
        ),
        "RoleDetailList[].PermissionsBoundary.PermissionsBoundaryArn": (
            FollowUp("iam", "GetPolicy", "PolicyArn"),
        ),
    },
    ("iam", "GetPolicy"): {
        "Policy.DefaultVersionId": (FollowUp("iam", "GetPolicyVersion", "VersionId"),),
    },
    (_AC, "ListAgentRuntimes"): {
        "agentRuntimes[].agentRuntimeId": (
            FollowUp(_AC, "ListAgentRuntimeEndpoints", "agentRuntimeId"),
        ),
        "agentRuntimes[].agentRuntimeArn": (FollowUp(_AC, "GetResourcePolicy", "resourceArn"),),
    },
    (_AC, "ListAgentRuntimeEndpoints"): {
        "runtimeEndpoints[].liveVersion": (
            FollowUp(_AC, "GetAgentRuntime", "agentRuntimeVersion"),
        ),
        "runtimeEndpoints[].targetVersion": (
            FollowUp(_AC, "GetAgentRuntime", "agentRuntimeVersion"),
        ),
        "runtimeEndpoints[].agentRuntimeEndpointArn": (
            FollowUp(_AC, "GetResourcePolicy", "resourceArn"),
        ),
    },
    (_AC, "ListHarnesses"): {
        "harnesses[].harnessId": (FollowUp(_AC, "GetHarness", "harnessId"),),
    },
    (_AC, "ListGateways"): {
        "items[].gatewayId": (
            FollowUp(_AC, "GetGateway", "gatewayIdentifier"),
            FollowUp(_AC, "ListGatewayTargets", "gatewayIdentifier"),
        ),
    },
    (_AC, "GetGateway"): {
        "gatewayArn": (FollowUp(_AC, "GetResourcePolicy", "resourceArn"),),
    },
    (_AC, "ListGatewayTargets"): {
        "items[].targetId": (FollowUp(_AC, "GetGatewayTarget", "targetId"),),
    },
    (_AC, "GetGatewayTarget"): {
        "targetConfiguration.mcp.lambda.lambdaArn": (
            FollowUp("lambda", "GetFunctionConfiguration", "FunctionName"),
        ),
    },
    (_AC, "ListCodeInterpreters"): {
        "codeInterpreterSummaries[].codeInterpreterId": (
            FollowUp(_AC, "GetCodeInterpreter", "codeInterpreterId"),
        ),
    },
    (_AC, "ListBrowsers"): {
        "browserSummaries[].browserId": (FollowUp(_AC, "GetBrowser", "browserId"),),
    },
    (_AC, "ListMemories"): {
        "memories[].id": (FollowUp(_AC, "GetMemory", "memoryId"),),
    },
    (_AC, "ListPolicyEngines"): {
        "policyEngines[].policyEngineId": (
            FollowUp(_AC, "GetPolicyEngine", "policyEngineId"),
            FollowUp(_AC, "ListPolicies", "policyEngineId"),
        ),
    },
    ("secretsmanager", "ListSecrets"): {
        "SecretList[].ARN": (FollowUp("secretsmanager", "GetResourcePolicy", "SecretId"),),
    },
    ("ecr", "DescribeRepositories"): {
        "repositories[].repositoryName": (
            FollowUp("ecr", "GetRepositoryPolicy", "repositoryName"),
        ),
    },
    ("s3", "ListBuckets"): {
        "Buckets[].Name": (FollowUp("s3", "GetBucketPolicy", "Bucket"),),
    },
    ("dynamodb", "ListTables"): {
        "TableNames[]": (FollowUp("dynamodb", "GetResourcePolicy", "ResourceArn"),),
    },
}

FOLLOW_UPS: Final[Mapping[tuple[str, str], Mapping[str, tuple[FollowUp, ...]]]] = MappingProxyType(
    {key: MappingProxyType(paths) for key, paths in _FOLLOW_UPS.items()}
)
"""Every read the collector derives from an earlier answer, by the keep path of the value
it takes (``aws._Run.follow`` reads no other path). For each item of that path the
outcome is the call, or a call not made with its reason (``snapshot.NotMadeReason``):
``value_withheld`` or ``value_missing`` when the value is not known, the reason of the
scope or of the parameter's pattern when it does not fit. Each value is needed."""


OPTIONAL_SOURCES: Final[Mapping[tuple[str, str], frozenset[str]]] = MappingProxyType(
    {
        (_AC, "ListAgentRuntimeEndpoints"): frozenset(
            {"runtimeEndpoints[].liveVersion", "runtimeEndpoints[].targetVersion"}
        ),
    }
)
"""The sources of ``FOLLOW_UPS`` that an item may leave out: an endpoint names the version
it serves and, while it is updated, the version it is updated to. Any other value of
which a read is derived and that the answer leaves out is ``value_missing``."""


def _check_needed() -> None:
    for key, paths in (*_ROLE_ARNS.items(), *_LISTED.items()):
        spec = ALLOWLIST.get(key)
        if spec is None:
            raise AllowlistError(f"{key}: names an operation that is not on the allowlist")
        leaves = dict(leaf_paths(spec.tree))
        for path in paths:
            if path not in leaves:
                raise AllowlistError(f"{key}: {path} is not on the keep-list")
    for key, exempt in NOT_NEEDED.items():
        leaves = dict(leaf_paths(ALLOWLIST[key].tree))
        for path in exempt:
            if path not in leaves or path in NAMING.get(key, frozenset()):
                raise AllowlistError(f"{key}: {path} is not a kept value that can be exempt")
    for key, follow in FOLLOW_UPS.items():
        for path, reads in follow.items():
            if path not in NEEDED.get(key, frozenset()):
                raise AllowlistError(f"{key}: {path}, of which a read is derived, is not needed")
            for read in reads:
                rule = ALLOWLIST[(read.service, read.operation)].parameters.get(read.parameter)
                if not isinstance(rule, Matching) or not rule.required:
                    raise AllowlistError(f"{key}: {read.operation} requires no {read.parameter}")
    for key, optional in OPTIONAL_SOURCES.items():
        if not optional <= set(FOLLOW_UPS.get(key, {})):
            raise AllowlistError(f"{key}: an optional source that is not a source")


_check_needed()

_INDEX: Final = re.compile(r"\[[0-9]+\]")


def needed_withheld(spec: OperationSpec, withheld: Iterable[str]) -> tuple[str, ...]:
    """The withheld paths of a page that are, or hold, a value of ``NEEDED``, each as its
    keep path (indexes as ``[]``), in order and once."""
    needed = NEEDED.get(spec.key, frozenset())
    found: dict[str, None] = {}
    for path in withheld:
        general = _INDEX.sub("[]", path)
        if any(
            kept == general or kept.startswith((f"{general}.", f"{general}[")) for kept in needed
        ):
            found[general] = None
    return tuple(found)


REQUIRED: Final[Mapping[tuple[str, str], frozenset[str]]] = MappingProxyType(
    {
        key: frozenset(paths)
        for key, paths in {
            (_AC, "ListAgentRuntimes"): (
                "agentRuntimes",
                "agentRuntimes[].agentRuntimeArn",
                "agentRuntimes[].agentRuntimeId",
                "agentRuntimes[].agentRuntimeName",
                "agentRuntimes[].agentRuntimeVersion",
                "agentRuntimes[].status",
            ),
            (_AC, "GetAgentRuntime"): (
                "agentRuntimeArn",
                "agentRuntimeArtifact.containerConfiguration.containerUri",
                "agentRuntimeId",
                "agentRuntimeName",
                "agentRuntimeVersion",
                "networkConfiguration.networkMode",
                "protocolConfiguration.serverProtocol",
                "roleArn",
                "status",
                "workloadIdentityDetails.workloadIdentityArn",
            ),
            (_AC, "ListAgentRuntimeEndpoints"): (
                "runtimeEndpoints",
                "runtimeEndpoints[].agentRuntimeArn",
                "runtimeEndpoints[].agentRuntimeEndpointArn",
                "runtimeEndpoints[].id",
                "runtimeEndpoints[].name",
                "runtimeEndpoints[].status",
            ),
            (_AC, "ListHarnesses"): (
                "harnesses",
                "harnesses[].arn",
                "harnesses[].harnessId",
                "harnesses[].harnessName",
                "harnesses[].status",
            ),
            (_AC, "GetHarness"): (
                "harness",
                "harness.arn",
                "harness.environment",
                "harness.environment.agentCoreRuntimeEnvironment.agentRuntimeArn",
                "harness.environment.agentCoreRuntimeEnvironment.networkConfiguration",
                "harness.environment.agentCoreRuntimeEnvironment.networkConfiguration.networkMode",
                "harness.environmentArtifact.containerConfiguration.containerUri",
                "harness.executionRoleArn",
                "harness.harnessId",
                "harness.harnessName",
                "harness.memory.agentCoreMemoryConfiguration.arn",
                "harness.model",
                "harness.model.bedrockModelConfig.modelId",
                "harness.model.geminiModelConfig.apiKeyArn",
                "harness.model.geminiModelConfig.modelId",
                "harness.model.liteLlmModelConfig.modelId",
                "harness.model.openAiModelConfig.apiKeyArn",
                "harness.model.openAiModelConfig.modelId",
                "harness.status",
                "harness.tools",
                "harness.tools[].config.agentCoreGateway.gatewayArn",
                "harness.tools[].config.agentCoreGateway.outboundAuth.oauth.providerArn",
                "harness.tools[].config.remoteMcp.outboundAuth.awsIam.service",
                "harness.tools[].type",
            ),
            (_AC, "ListGateways"): (
                "items",
                "items[].authorizerType",
                "items[].gatewayId",
                "items[].name",
                "items[].status",
            ),
            (_AC, "GetGateway"): (
                "authorizerType",
                "gatewayArn",
                "gatewayId",
                "name",
                "policyEngineConfiguration.arn",
                "policyEngineConfiguration.mode",
                "status",
                "workloadIdentityDetails.workloadIdentityArn",
            ),
            (_AC, "ListGatewayTargets"): (
                "items",
                "items[].status",
                "items[].targetId",
            ),
            (_AC, "GetGatewayTarget"): (
                "credentialProviderConfigurations",
                "credentialProviderConfigurations[].credentialProvider.apiKeyCredentialProvider.providerArn",
                "credentialProviderConfigurations[].credentialProvider.iamCredentialProvider.service",
                "credentialProviderConfigurations[].credentialProvider.oauthCredentialProvider.providerArn",
                "credentialProviderConfigurations[].credentialProviderType",
                "gatewayArn",
                "status",
                "targetConfiguration",
                "targetConfiguration.http.agentcoreRuntime.arn",
                "targetConfiguration.mcp.lambda.lambdaArn",
                "targetId",
            ),
            (_AC, "ListCodeInterpreters"): (
                "codeInterpreterSummaries",
                "codeInterpreterSummaries[].codeInterpreterArn",
                "codeInterpreterSummaries[].codeInterpreterId",
                "codeInterpreterSummaries[].status",
            ),
            (_AC, "GetCodeInterpreter"): (
                "codeInterpreterArn",
                "codeInterpreterId",
                "name",
                "networkConfiguration",
                "networkConfiguration.networkMode",
                "status",
            ),
            (_AC, "ListBrowsers"): (
                "browserSummaries",
                "browserSummaries[].browserArn",
                "browserSummaries[].browserId",
                "browserSummaries[].status",
            ),
            (_AC, "GetBrowser"): (
                "browserArn",
                "browserId",
                "name",
                "networkConfiguration",
                "networkConfiguration.networkMode",
                "status",
            ),
            (_AC, "ListMemories"): ("memories",),
            (_AC, "GetMemory"): (
                "memory",
                "memory.arn",
                "memory.id",
                "memory.name",
                "memory.status",
            ),
            (_AC, "ListPolicyEngines"): (
                "policyEngines",
                "policyEngines[].policyEngineArn",
                "policyEngines[].policyEngineId",
                "policyEngines[].status",
            ),
            (_AC, "GetPolicyEngine"): (
                "policyEngineArn",
                "policyEngineId",
                "status",
            ),
            (_AC, "ListPolicies"): (
                "policies",
                "policies[].definition",
                "policies[].definition.cedar.statement",
                "policies[].definition.policy.statement",
                "policies[].policyArn",
                "policies[].policyEngineId",
                "policies[].policyId",
                "policies[].status",
            ),
            (_AC, "ListWorkloadIdentities"): (
                "workloadIdentities",
                "workloadIdentities[].name",
                "workloadIdentities[].workloadIdentityArn",
            ),
            (_AC, "ListOauth2CredentialProviders"): (
                "credentialProviders",
                "credentialProviders[].credentialProviderArn",
                "credentialProviders[].credentialProviderVendor",
                "credentialProviders[].name",
            ),
            (_AC, "ListApiKeyCredentialProviders"): (
                "credentialProviders",
                "credentialProviders[].credentialProviderArn",
                "credentialProviders[].name",
            ),
        }.items()
    }
)
"""The kept members that botocore's model marks as required in their structure, by keep
path, for each operation that has any: what an answer always holds where it holds the
structure. The table is the model's: the tests hold it equal to botocore's model of each
operation in both directions (tests/test_collector/test_required_members.py), so a member
the model requires is in it whether or not anyone chose it.

An answer that holds a structure without a member it requires is not one the model
allows, so the member is not collected, never absent (review V5b, 4): missing_required
names each such member the converter reads, which leaves the collection incomplete as a
withheld value does, and the converter reads it as unknown."""


def _reads(path: str, needed: frozenset[str]) -> bool:
    """Whether a member is, or holds, a value the analysis needs (NEEDED)."""
    return any(kept == path or kept.startswith((f"{path}.", f"{path}[")) for kept in needed)


def _read_required() -> Mapping[tuple[str, str], frozenset[str]]:
    found: dict[tuple[str, str], frozenset[str]] = {}
    for key, paths in REQUIRED.items():
        spec = ALLOWLIST.get(key)
        if spec is None:
            raise AllowlistError(f"{key}: names an operation that is not on the allowlist")
        members = _member_paths(spec.tree, "")
        for path in paths:
            if path not in members:
                raise AllowlistError(f"{key}: {path} is not a kept member")
        needed = NEEDED.get(key, frozenset())
        read = frozenset(path for path in paths if _reads(path, needed))
        if read:
            found[key] = read
    return MappingProxyType(found)


def _member_paths(tree: Struct, prefix: str) -> frozenset[str]:
    """Every member of a keep tree by its keep path: leaves, structures and lists."""
    found: set[str] = set()
    for name, node in tree.members.items():
        path = f"{prefix}{name}"
        found.add(path)
        if isinstance(node, ListOf):
            node = node.item
            path += "[]"
        if isinstance(node, Struct):
            found |= _member_paths(node, f"{path}.")
    return frozenset(found)


READ_REQUIRED: Final[Mapping[tuple[str, str], frozenset[str]]] = _read_required()
"""The members of REQUIRED that the converter reads: those that are, or hold, a value
of NEEDED. A required member that only a value of NOT_NEEDED stands for, such as
the state of a resource, is read by no part of the analysis, so an answer without it
leaves nothing unknown."""


def missing_required(
    spec: OperationSpec, data: Mapping[str, object], withheld: Iterable[str]
) -> tuple[str, ...]:
    """The members of READ_REQUIRED that a kept page leaves out where it holds their
    structure, by keep path (indexes as []), sorted and once. A member that redaction
    withheld is needed_withheld's, and one below a structure or an item that the page
    does not hold is not asked for."""
    required = READ_REQUIRED.get(spec.key)
    if not required:
        return ()
    held_back = frozenset(withheld)
    found: set[str] = set()
    stack: list[tuple[Struct, object, str, str]] = [(spec.tree, data, "", "")]
    while stack:
        node, value, at, general = stack.pop()
        if not isinstance(value, Mapping):
            continue
        for name, child in node.members.items():
            here, kept = f"{at}{name}", f"{general}{name}"
            member = value.get(name)
            if member is None:
                if kept in required and here not in held_back:
                    found.add(kept)
                continue
            if isinstance(child, ListOf) and isinstance(child.item, Struct):
                if isinstance(member, list):
                    stack.extend(
                        (child.item, item, f"{here}[{index}].", f"{kept}[].")
                        for index, item in enumerate(member)
                    )
            elif isinstance(child, Struct):
                stack.append((child, member, f"{here}.", f"{kept}."))
    return tuple(sorted(found))


_NAME_KINDS: Final = frozenset({LeafKind.ARN, LeafKind.ID, LeafKind.NAME_IN_ARN})


def _check_resource_names() -> None:
    for key, paths in RESOURCE_NAMES.items():
        spec = ALLOWLIST.get(key)
        if spec is None:
            raise AllowlistError(f"{key}: names an operation that is not on the allowlist")
        leaves = dict(leaf_paths(spec.tree))
        for path in paths:
            leaf = leaves.get(path)
            if leaf is None or leaf.kind not in _NAME_KINDS:
                raise AllowlistError(f"{key}: {path} is not a kept ARN, id or name")


_check_resource_names()

ABSENT_CODES_NOT_MODELED: Final[Mapping[tuple[str, str, str], str]] = MappingProxyType(
    {
        ("s3", "GetBucketPolicy", "NoSuchBucketPolicy"): (
            "Amazon S3 returns it for a bucket without a policy; the S3 model lists no errors."
        ),
        ("s3", "GetBucketPolicy", "NoSuchBucket"): (
            "The bucket was deleted between ListBuckets and GetBucketPolicy; not modeled."
        ),
    }
)
"""Absent codes that the botocore model does not list, with the reason each is right."""


def spec_for(service: str, operation: str) -> OperationSpec:
    """The spec of one operation; raises ``AllowlistError`` when it is not allowed."""
    spec = ALLOWLIST.get((service, operation))
    if spec is None:
        raise AllowlistError(
            f"{shown(service)} {shown(operation)} is not on the collector's allowlist"
        )
    return spec


# ---------------------------------------------------------------------------
# Never called
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NotCalled:
    """IAM actions the collector never calls, and why."""

    actions: tuple[str, ...]
    reason: str


def _named(service: str, *names: str) -> tuple[str, ...]:
    return tuple(f"{service}:{name}" for name in names)


NOT_CALLED: Final[tuple[NotCalled, ...]] = (
    NotCalled(
        (
            *_named("secretsmanager", "GetSecretValue", "BatchGetSecretValue"),
            *_named(
                "bedrock-agentcore",
                "GetResourceApiKey",
                "GetResourceOauth2Token",
                "GetResourcePaymentToken",
                "GetWorkloadAccessToken",
                "GetWorkloadAccessTokenForJWT",
                "GetWorkloadAccessTokenForUserId",
            ),
        ),
        "They return secret values or tokens. The vendored IAM reference marks "
        "GetResourceApiKey a plain read, so annotations cannot be relied on here.",
    ),
    NotCalled(
        _named(
            "bedrock-agentcore",
            "ListEvents",
            "GetEvent",
            "ListMemoryRecords",
            "GetMemoryRecord",
            "RetrieveMemoryRecords",
            "ListSessions",
            "ListActors",
            "ListBrowserSessions",
            "GetBrowserSession",
            "ListCodeInterpreterSessions",
            "GetCodeInterpreterSession",
        ),
        "Memory contents and sessions: what users and agents said and did.",
    ),
    NotCalled(
        _named(
            "bedrock-agentcore",
            "GetApiKeyCredentialProvider",
            "GetOauth2CredentialProvider",
            "GetPaymentCredentialProvider",
            "GetTokenVault",
        ),
        "Credential provider details; the names and ARNs from the List calls are enough.",
    ),
    NotCalled(
        _named("ecr", "GetAuthorizationToken", "BatchGetImage", "GetDownloadUrlForLayer"),
        "Registry credentials and image content.",
    ),
    NotCalled(
        _named("lambda", "GetFunction", "ListFunctions"),
        "GetFunction returns a presigned URL to the code; ListFunctions returns the "
        "environment variables of every function.",
    ),
    NotCalled(
        _named("secretsmanager", "DescribeSecret"),
        "Not needed: ListSecrets gives the metadata that is kept.",
    ),
    NotCalled(
        (
            *_named("bedrock-agentcore", "ListTagsForResource"),
            *_named("iam", "ListRoleTags", "ListPolicyTags"),
            *_named("ecr", "ListTagsForResource"),
            *_named("s3", "GetBucketTagging"),
            *_named("dynamodb", "ListTagsOfResource"),
            *_named("lambda", "ListTags"),
        ),
        "Tags can name people; ABAC conditions stay conditional without them.",
    ),
    NotCalled(
        _named(
            "iam",
            "ListUsers",
            "GetUser",
            "ListGroups",
            "GetGroup",
            "ListAccessKeys",
            "GetAccessKeyLastUsed",
            "GetLoginProfile",
            "ListSSHPublicKeys",
            "GetSSHPublicKey",
            "ListServiceSpecificCredentials",
            "ListSigningCertificates",
            "ListMFADevices",
            "ListVirtualMFADevices",
            "GetCredentialReport",
        ),
        "IAM users, groups and their credentials: people, not agents.",
    ),
    NotCalled(
        (
            *_named("s3", "GetObject", "GetObjectVersion", "ListBucket", "ListBucketVersions"),
            *_named(
                "dynamodb",
                "GetItem",
                "BatchGetItem",
                "Query",
                "Scan",
                "GetRecords",
                "GetShardIterator",
            ),
        ),
        "Data in buckets and tables.",
    ),
    NotCalled(
        _named("kms", "Decrypt", "GetKeyPolicy", "DescribeKey"),
        "KMS key policies are out of scope, and nothing is decrypted.",
    ),
)
"""IAM actions the collector never calls; the shipped policy denies each."""


def allowed_actions() -> frozenset[str]:
    """Every IAM action of the allowlist."""
    return frozenset(action for spec in _SPECS for action in spec.iam_actions)


def denied_actions() -> frozenset[str]:
    """Every IAM action of ``NOT_CALLED``."""
    return frozenset(action for entry in NOT_CALLED for action in entry.actions)


POLICY_FILE: Final = "collector-iam-policy.json"
"""The shipped policy, under ``threatcode/agentcore/data``."""


def collector_policy() -> dict[str, object]:
    """The IAM policy that lets the collector make exactly the allowlisted calls."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ThreatCodeAgentCoreCollectorReads",
                "Effect": "Allow",
                "Action": sorted(allowed_actions()),
                "Resource": "*",
            },
            {
                "Sid": "ThreatCodeAgentCoreCollectorNeverCalls",
                "Effect": "Deny",
                "Action": sorted(denied_actions()),
                "Resource": "*",
            },
        ],
    }


def collector_policy_text() -> str:
    """``collector_policy`` as the shipped file spells it."""
    return json.dumps(collector_policy(), indent=2) + "\n"


def shipped_policy_text() -> str:
    """The policy file that ships with ThreatCode, as ``threatcode agentcore policy`` prints it."""
    return read_bytes(POLICY_FILE).decode("utf-8")

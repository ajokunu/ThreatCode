"""Typed, cached access to the AWS data snapshots vendored with ThreatCode.

The snapshots live in ``data/snapshots`` next to this module and are written
by ``scripts/refresh_agentcore_data.py``; ``manifest.json`` there names the
source, the retrieval date and the SHA-256 of every file. This module answers
questions about that data and never reaches for the network:

- CloudFormation: does a resource type have a property path, which enum values
  does the schema allow there, what does ``Ref`` return and which attributes
  does ``Fn::GetAtt`` offer;
- IAM: is an action known for its service, which resource types and ARN
  formats does it apply to, and which actions authorize an API operation;
- AWS managed policies: the document of a vendored policy, or for any other
  policy in the index whether its current version holds a Deny. The index is
  the list of AWS's managed policy reference guide, which is not every AWS
  managed policy; see ``managed_policy`` for what "unknown" obliges a caller to.

Property paths are dotted, with ``*`` for the items of a list and the values
of a map, for example ``NetworkConfiguration.NetworkMode`` or
``CredentialProviderConfigurations.*.CredentialProviderType``.

A value the snapshot does not know is reported as unknown, never as an error
and never as a match: AWS adds enum values, actions and policies faster than
any snapshot is refreshed.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from functools import cache, lru_cache
from typing import Any

from threatcode.agentcore._data import AgentCoreDataError, parse_json_object, read_bytes

SNAPSHOT_DIR = "snapshots"
MANIFEST_PATH = f"{SNAPSHOT_DIR}/manifest.json"
MANIFEST_FORMAT = 1
REF_SEPARATOR = "|"

JsonScalar = str | int | float | bool | None

_MAX_REF_CHAIN = 32
_MANAGED_POLICY_ARN_RE = re.compile(r"arn:[a-z0-9-]+:iam::(?P<account>[^:]*):policy/(?P<rest>.+)")
_TYPE_NAME_RE = re.compile(r"[A-Za-z0-9]+::[A-Za-z0-9]+::[A-Za-z0-9]+")


class SnapshotError(AgentCoreDataError):
    """The vendored snapshot is missing, corrupt or does not match its manifest, or it was
    asked a question it cannot read (see the subclasses)."""


class UnknownResourceTypeError(SnapshotError):
    """The CloudFormation resource type is not part of the vendored snapshot."""


class UnknownServiceError(SnapshotError):
    """The IAM service prefix is not part of the vendored snapshot."""


class PropertyPathError(SnapshotError, ValueError):
    """What was passed as a property path is not one: not text, not a sequence of names."""


class ActionNameError(SnapshotError, ValueError):
    """What was passed as an IAM action is not of the form ``service:Action``."""


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SnapshotFile:
    """One vendored file, as the manifest describes it."""

    path: str
    kind: str
    describes: str
    source_url: str
    retrieved: str
    transform: str
    sha256: str
    size: int
    source_member: str | None = None
    upstream_sha256: str | None = None


@dataclass(frozen=True)
class Manifest:
    retrieved: str
    files: tuple[SnapshotFile, ...]
    transforms: tuple[tuple[str, str], ...]

    def file(self, path: str) -> SnapshotFile | None:
        return next((entry for entry in self.files if entry.path == path), None)

    @property
    def total_bytes(self) -> int:
        return sum(entry.size for entry in self.files)


def _text_field(entry: Mapping[str, Any], key: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        raise SnapshotError(f"{MANIFEST_PATH}: an entry has no {key}: {dict(entry)!r}")
    return value


def _optional_text(entry: Mapping[str, Any], key: str) -> str | None:
    value = entry.get(key)
    if value is not None and not isinstance(value, str):
        raise SnapshotError(f"{MANIFEST_PATH}: {key} must be text: {dict(entry)!r}")
    return value


@lru_cache(maxsize=1)
def manifest() -> Manifest:
    """The manifest of the vendored snapshot."""
    data = parse_json_object(read_bytes(MANIFEST_PATH), MANIFEST_PATH)
    if data.get("format") != MANIFEST_FORMAT:
        raise SnapshotError(
            f"{MANIFEST_PATH}: format {data.get('format')!r}, expected {MANIFEST_FORMAT}"
        )
    entries = data.get("files")
    transforms = data.get("transforms")
    if not isinstance(entries, list) or not isinstance(transforms, dict):
        raise SnapshotError(f"{MANIFEST_PATH}: needs a files list and a transforms object")
    files: list[SnapshotFile] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise SnapshotError(f"{MANIFEST_PATH}: a file entry is not an object")
        size = entry.get("bytes")
        if not isinstance(size, int) or isinstance(size, bool):
            raise SnapshotError(f"{MANIFEST_PATH}: an entry has no byte count: {entry!r}")
        files.append(
            SnapshotFile(
                path=_text_field(entry, "path"),
                kind=_text_field(entry, "kind"),
                describes=_text_field(entry, "describes"),
                source_url=_text_field(entry, "source_url"),
                retrieved=_text_field(entry, "retrieved"),
                transform=_text_field(entry, "transform"),
                sha256=_text_field(entry, "sha256"),
                size=size,
                source_member=_optional_text(entry, "source_member"),
                upstream_sha256=_optional_text(entry, "upstream_sha256"),
            )
        )
    paths = [entry.path for entry in files]
    if len(set(paths)) != len(paths):
        raise SnapshotError(f"{MANIFEST_PATH}: a path is listed twice")
    return Manifest(
        retrieved=_text_field(data, "retrieved"),
        files=tuple(files),
        transforms=tuple(sorted((str(k), str(v)) for k, v in transforms.items())),
    )


def snapshot_date() -> str:
    """The day the snapshot was retrieved from AWS, as ``YYYY-MM-DD``."""
    return manifest().retrieved


def read_snapshot_file(path: str) -> bytes:
    """The bytes of one vendored file, checked against the manifest."""
    entry = manifest().file(path)
    if entry is None:
        raise SnapshotError(f"{path} is not listed in {MANIFEST_PATH}")
    raw = read_bytes(f"{SNAPSHOT_DIR}/{path}")
    if hashlib.sha256(raw).hexdigest() != entry.sha256:
        raise SnapshotError(
            f"the vendored file {path} does not match the SHA-256 in {MANIFEST_PATH}; "
            "regenerate the snapshot with scripts/refresh_agentcore_data.py"
        )
    return raw


def verify_snapshot() -> list[str]:
    """Every file whose stored bytes are missing or differ from the manifest."""
    problems: list[str] = []
    for entry in manifest().files:
        try:
            raw = read_snapshot_file(entry.path)
        except AgentCoreDataError as exc:
            problems.append(str(exc))
            continue
        if len(raw) != entry.size:
            problems.append(f"{entry.path}: {len(raw)} bytes stored, {entry.size} in the manifest")
    return problems


@cache
def _snapshot_json(path: str) -> dict[str, Any]:
    return parse_json_object(read_snapshot_file(path), f"{SNAPSHOT_DIR}/{path}")


def _paths_of_kind(kind: str) -> tuple[SnapshotFile, ...]:
    return tuple(entry for entry in manifest().files if entry.kind == kind)


def _only_file(kind: str) -> SnapshotFile:
    entries = _paths_of_kind(kind)
    if len(entries) != 1:
        raise SnapshotError(f"{MANIFEST_PATH}: expected one {kind} file, found {len(entries)}")
    return entries[0]


# ---------------------------------------------------------------------------
# CloudFormation
# ---------------------------------------------------------------------------


class EnumMatch(str, Enum):
    """How a value relates to the enum the vendored schema gives for a property."""

    KNOWN = "known"
    """The schema lists an enum for the property and the value is in it."""
    UNKNOWN = "unknown"
    """The snapshot cannot vouch for the value: it is not in the enum, or the type or the
    property is not in the snapshot. It may be newer than the snapshot."""
    UNCONSTRAINED = "unconstrained"
    """The property exists and the schema lists no enum for it."""


@dataclass(frozen=True)
class PropertyInfo:
    """What the vendored schema says about one property path."""

    type_name: str
    path: str
    types: tuple[str, ...]
    enum: tuple[JsonScalar, ...] | None
    """Allowed values, or None when the schema lists no enum."""
    default: JsonScalar = None
    pattern: str | None = None


@dataclass(frozen=True)
class ReturnValues:
    """What ``Ref`` and ``Fn::GetAtt`` return for a resource type.

    Two AWS sources describe ``Ref``: the resource type schema, whose primary
    identifier is what CloudFormation returns for a registry resource type, and
    the template reference page, which shows an example value. They disagree
    for some types; ``ref_sources_agree`` says whether the documented example
    has the shape the schema requires of the identifier.
    """

    type_name: str
    ref_properties: tuple[str, ...]
    """Primary identifier of the schema; several values are joined by ``|``."""
    ref_documented_example: str | None
    ref_sources_agree: bool | None
    """False when one source says ARN and the other says id; None when the page shows no
    example or the schema gives no pattern to compare it with."""
    getatt: tuple[str, ...]
    """Read-only properties of the schema, dotted."""
    getatt_documented: tuple[str, ...]
    """Attribute names the template reference page lists."""


def _schema_file(type_name: str) -> str:
    return f"cloudformation/{type_name.replace('::', '-').lower()}.json"


@lru_cache(maxsize=1)
def cloudformation_types() -> tuple[str, ...]:
    """Every resource type whose schema is vendored, sorted."""
    names = [
        _snapshot_json(entry.path)["typeName"] for entry in _paths_of_kind("cloudformation-schema")
    ]
    return tuple(sorted(str(name) for name in names))


def has_resource_type(type_name: str) -> bool:
    return type_name in cloudformation_types()


def _schema(type_name: str) -> dict[str, Any]:
    if not isinstance(type_name, str) or not _TYPE_NAME_RE.fullmatch(type_name):
        raise UnknownResourceTypeError(f"not a CloudFormation resource type name: {type_name!r}")
    if not has_resource_type(type_name):
        raise UnknownResourceTypeError(
            f"the CloudFormation schema of {type_name} is not vendored "
            f"(snapshot of {snapshot_date()}); add the type to scripts/refresh_agentcore_data.py"
        )
    return _snapshot_json(_schema_file(type_name))


def _split_path(path: str | Sequence[str]) -> tuple[str, ...]:
    if isinstance(path, str):
        parts: tuple[object, ...] = tuple(path.split("."))
    elif isinstance(path, Sequence) and not isinstance(path, (bytes, bytearray)):
        parts = tuple(path)
    else:
        parts = ()
    if not parts or any(not isinstance(part, str) or not part for part in parts):
        raise PropertyPathError(f"not a property path: {path!r}")
    return tuple(str(part) for part in parts)


def _deref(node: Any, definitions: Mapping[str, Any]) -> dict[str, Any] | None:
    """Follow ``$ref`` links to a schema node; None when a link is broken or circular."""
    for _ in range(_MAX_REF_CHAIN):
        if not isinstance(node, dict):
            return None
        ref = node.get("$ref")
        if not isinstance(ref, str):
            return node
        node = definitions.get(ref.rsplit("/", 1)[-1])
    return None


def _alternatives(
    node: Any, definitions: Mapping[str, Any], depth: int = 0
) -> Iterator[dict[str, Any]]:
    """The node itself and every branch of its ``oneOf``, ``anyOf`` and ``allOf``."""
    resolved = _deref(node, definitions)
    if resolved is None or depth > _MAX_REF_CHAIN:
        return
    yield resolved
    for keyword in ("oneOf", "anyOf", "allOf"):
        branches = resolved.get(keyword)
        if isinstance(branches, list):
            for branch in branches:
                yield from _alternatives(branch, definitions, depth + 1)


def _children(node: Mapping[str, Any], segment: str) -> Iterator[Any]:
    if segment == "*":
        for keyword in ("items", "additionalProperties"):
            if isinstance(node.get(keyword), dict):
                yield node[keyword]
        patterns = node.get("patternProperties")
        if isinstance(patterns, dict):
            yield from patterns.values()
        return
    properties = node.get("properties")
    if isinstance(properties, dict) and segment in properties:
        yield properties[segment]


def _nodes_at(type_name: str, path: str | Sequence[str]) -> list[dict[str, Any]]:
    schema = _schema(type_name)
    definitions = schema.get("definitions") or {}
    current: list[dict[str, Any]] = [schema]
    for segment in _split_path(path):
        following: list[dict[str, Any]] = []
        for node in current:
            for child in _children(node, segment):
                following.extend(_alternatives(child, definitions))
        if not following:
            return []
        current = following
    return current


def property_info(type_name: str, path: str | Sequence[str]) -> PropertyInfo | None:
    """What the schema of ``type_name`` says at ``path``; None when there is no such path.

    Raises ``UnknownResourceTypeError`` when the type is not vendored and
    ``PropertyPathError`` when ``path`` is not a property path. Both are ``SnapshotError``;
    the second is also a ``ValueError``.
    """
    nodes = _nodes_at(type_name, path)
    if not nodes:
        return None
    types: list[str] = []
    values: list[JsonScalar] = []
    open_ended = False
    default: JsonScalar = None
    pattern: str | None = None
    for node in nodes:
        declared = node.get("type")
        for name in declared if isinstance(declared, list) else [declared]:
            if isinstance(name, str) and name not in types:
                types.append(name)
        listed = node["enum"] if isinstance(node.get("enum"), list) else None
        if "const" in node:
            listed = [*(listed or []), node["const"]]
        if listed is not None:
            values.extend(v for v in listed if _is_scalar(v) and v not in values)
        elif declared is not None:
            open_ended = True
        if default is None and _is_scalar(node.get("default")):
            default = node.get("default")
        if pattern is None and isinstance(node.get("pattern"), str):
            pattern = node["pattern"]
    return PropertyInfo(
        type_name=type_name,
        path=".".join(_split_path(path)),
        types=tuple(types),
        enum=tuple(values) if values and not open_ended else None,
        default=default,
        pattern=pattern,
    )


def _is_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def has_property(type_name: str, path: str | Sequence[str]) -> bool:
    """Whether the vendored schema of ``type_name`` has ``path``."""
    return bool(_nodes_at(type_name, path))


def enum_values(type_name: str, path: str | Sequence[str]) -> tuple[JsonScalar, ...] | None:
    """The values the schema allows at ``path``; None when it lists none or has no such path."""
    info = property_info(type_name, path)
    return info.enum if info is not None else None


def classify_enum_value(type_name: str, path: str | Sequence[str], value: object) -> EnumMatch:
    """Classify a value found in a template.

    Never raises for input the snapshot cannot answer about: a type that is not vendored
    or not text, a path that is not a property path (None included), a value of any type.
    All of these are ``UNKNOWN``.
    """
    if not isinstance(type_name, str) or not has_resource_type(type_name):
        return EnumMatch.UNKNOWN
    try:
        info = property_info(type_name, path)
    except PropertyPathError:
        return EnumMatch.UNKNOWN
    if info is None:
        return EnumMatch.UNKNOWN
    if info.enum is None:
        return EnumMatch.UNCONSTRAINED
    known = any(type(member) is type(value) and member == value for member in info.enum)
    return EnumMatch.KNOWN if known else EnumMatch.UNKNOWN


def required_properties(type_name: str) -> tuple[str, ...]:
    """The top-level properties a template must set, as the schema's ``required`` lists them.

    A property that is not listed is optional: a resource may be declared without it.
    Raises ``UnknownResourceTypeError`` when the type is not vendored.
    """
    required = _schema(type_name).get("required")
    return tuple(str(name) for name in required) if isinstance(required, list) else ()


def _dotted(pointer: object) -> str:
    text = str(pointer)
    prefix = "/properties/"
    return text[len(prefix) :].replace("/", ".") if text.startswith(prefix) else text


@lru_cache(maxsize=1)
def _documented_return_values() -> dict[str, Any]:
    return _snapshot_json(_only_file("cloudformation-return-values").path)


def _example_fits(type_name: str, properties: Sequence[str], example: str) -> bool | None:
    """Whether a documented ``Ref`` example has the shape the schema gives the identifier.

    An example that matches the identifier's pattern fits. Otherwise the only
    question is ARN or not: reference pages use made-up names that often miss
    the exact pattern, so an ARN example for an ARN-typed identifier still
    fits, while an ARN example for an id (or the reverse) does not.
    """
    parts = example.split(REF_SEPARATOR) if len(properties) > 1 else [example]
    if len(parts) != len(properties):
        return False
    verdict: bool | None = True
    for name, part in zip(properties, parts, strict=True):
        info = property_info(type_name, name)
        if info is None or info.pattern is None:
            return None
        try:
            if re.fullmatch(info.pattern, part) is not None:
                continue
        except re.error:
            return None
        pattern_is_arn = info.pattern.lstrip("^(").startswith("arn:")
        if pattern_is_arn != part.startswith("arn:"):
            return False
        if not pattern_is_arn:
            verdict = None  # two non-ARN shapes that differ: cannot tell
    return verdict


@cache
def return_values(type_name: str) -> ReturnValues:
    """What ``Ref`` and ``Fn::GetAtt`` return for ``type_name``.

    Raises ``UnknownResourceTypeError`` when the type is not vendored.
    """
    schema = _schema(type_name)
    properties = tuple(_dotted(pointer) for pointer in schema.get("primaryIdentifier") or [])
    documented = _documented_return_values().get(type_name)
    documented = documented if isinstance(documented, dict) else {}
    example = documented.get("ref_example")
    example = example if isinstance(example, str) and example else None
    listed = documented.get("getatt")
    return ReturnValues(
        type_name=type_name,
        ref_properties=properties,
        ref_documented_example=example,
        ref_sources_agree=(
            _example_fits(type_name, properties, example) if example and properties else None
        ),
        getatt=tuple(_dotted(pointer) for pointer in schema.get("readOnlyProperties") or []),
        getatt_documented=tuple(str(name) for name in listed) if isinstance(listed, list) else (),
    )


def ref_returns(type_name: str) -> tuple[str, ...]:
    """The properties whose values ``Ref`` returns, joined by ``|`` when there are several."""
    return return_values(type_name).ref_properties


def getatt_attributes(type_name: str) -> tuple[str, ...]:
    """The attributes ``Fn::GetAtt`` offers: the read-only properties of the schema."""
    return return_values(type_name).getatt


# ---------------------------------------------------------------------------
# IAM service reference
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class IamResourceType:
    service: str
    name: str
    arn_formats: tuple[str, ...]
    condition_keys: tuple[str, ...]


@dataclass(frozen=True)
class IamAction:
    service: str
    name: str
    resource_types: tuple[str, ...]
    """Names of the resource types the action can be scoped to; empty means ``*`` only."""
    condition_keys: tuple[str, ...]
    annotations: tuple[str, ...]
    """The properties AWS marks true, for example ``IsWrite`` or ``IsList``."""

    @property
    def qualified_name(self) -> str:
        return f"{self.service}:{self.name}"


@dataclass(frozen=True)
class AuthorizedAction:
    """One IAM action that authorizes an API operation."""

    service: str
    name: str
    context: tuple[tuple[str, tuple[str, ...]], ...] = ()
    """Condition context AWS states with the action, for example
    ``("iam:PassedToService", ("bedrock-agentcore.amazonaws.com",))`` on ``iam:PassRole``."""

    @property
    def qualified_name(self) -> str:
        return f"{self.service}:{self.name}"


@dataclass(frozen=True)
class IamOperation:
    """An API operation and the IAM actions that authorize a call of it.

    AWS lists every action a call can need. Some apply only to some requests:
    ``iam:PassRole`` when the request passes a role, ``TagResource`` when it passes tags.

    For some operations the reference names no authorizing action at all, for example
    ``InvokeBrowser`` of ``bedrock-agentcore``. Their ``authorized_actions`` is empty
    and ``actions_published`` is False. That is the reference being silent. It is not
    a statement that a call needs no permission.
    """

    service: str
    name: str
    authorized_actions: tuple[AuthorizedAction, ...]
    """Empty when the reference names none; see ``actions_published``."""

    @property
    def actions_published(self) -> bool:
        """Whether the reference names at least one action that authorizes the operation.

        False means "not published": the snapshot cannot say what a call needs, so a
        caller must treat the operation as unknown, not as open to everyone.
        """
        return bool(self.authorized_actions)

    @property
    def action_names(self) -> tuple[str, ...]:
        """The qualified names of the authorizing actions, sorted."""
        return tuple(sorted(action.qualified_name for action in self.authorized_actions))

    def passed_to_services(self) -> tuple[str, ...]:
        """The service principals AWS names for ``iam:PassRole`` on this operation."""
        found: list[str] = []
        for action in self.authorized_actions:
            if action.qualified_name == "iam:PassRole":
                for key, values in action.context:
                    if key == "iam:PassedToService":
                        found.extend(value for value in values if value not in found)
        return tuple(found)


class ActionScoping(str, Enum):
    """What a policy can put in ``Resource`` for an action, as far as the snapshot knows."""

    UNKNOWN = "unknown"
    """The action is not in the vendored reference, so the snapshot cannot say. It may be
    newer than the snapshot, or misspelt."""
    WILDCARD_ONLY = "wildcard-only"
    """The action is known and the reference lists no resource type for it: only ``*``
    scopes it."""
    RESOURCE_TYPES = "resource-types"
    """The action is known and can be scoped to the resource types listed."""


@dataclass(frozen=True)
class ActionScope:
    """The resource types an IAM action applies to; see ``action_scope``."""

    action: str
    """The action as AWS spells it when it is known, otherwise as it was asked for."""
    scoping: ActionScoping
    resource_types: tuple[IamResourceType, ...] = ()
    """Empty unless ``scoping`` is ``RESOURCE_TYPES``."""

    @property
    def known(self) -> bool:
        return self.scoping is not ActionScoping.UNKNOWN

    @property
    def arn_formats(self) -> tuple[str, ...]:
        """Every ARN format of the resource types, without repeats."""
        formats: list[str] = []
        for resource in self.resource_types:
            formats.extend(fmt for fmt in resource.arn_formats if fmt not in formats)
        return tuple(formats)


@dataclass(frozen=True)
class _Service:
    name: str
    actions: Mapping[str, IamAction]
    resources: Mapping[str, IamResourceType]
    operations: Mapping[str, IamOperation]
    condition_keys: tuple[str, ...]


def _names(items: Any) -> tuple[str, ...]:
    if not isinstance(items, list):
        return ()
    return tuple(str(i["Name"]) if isinstance(i, dict) and "Name" in i else str(i) for i in items)


@lru_cache(maxsize=1)
def iam_services() -> tuple[str, ...]:
    """Every service prefix whose reference is vendored, sorted."""
    return tuple(
        sorted(
            entry.path[len("iam/") : -len(".json")]
            for entry in _paths_of_kind("iam-service-reference")
        )
    )


@cache
def _service(service: str) -> _Service:
    key = service.lower() if isinstance(service, str) else ""
    if key not in iam_services():
        raise UnknownServiceError(
            f"the IAM service reference of {service!r} is not vendored "
            f"(snapshot of {snapshot_date()}); add it to scripts/refresh_agentcore_data.py"
        )
    data = _snapshot_json(f"iam/{key}.json")
    actions: dict[str, IamAction] = {}
    for raw in data.get("Actions") or []:
        flags = (raw.get("Annotations") or {}).get("Properties") or {}
        action = IamAction(
            service=key,
            name=str(raw["Name"]),
            resource_types=_names(raw.get("Resources")),
            condition_keys=_names(raw.get("ActionConditionKeys")),
            annotations=tuple(sorted(str(flag) for flag, on in flags.items() if on is True)),
        )
        actions[action.name.lower()] = action
    resources = {
        str(raw["Name"]): IamResourceType(
            service=key,
            name=str(raw["Name"]),
            arn_formats=_names(raw.get("ARNFormats")),
            condition_keys=_names(raw.get("ConditionKeys")),
        )
        for raw in data.get("Resources") or []
    }
    for action in actions.values():
        undefined = [name for name in action.resource_types if name not in resources]
        if undefined:
            raise SnapshotError(
                f"iam/{key}.json: {action.qualified_name} names the resource type "
                f"{', '.join(undefined)}, which the file does not define"
            )
    listed = data.get("Operations")
    if not isinstance(listed, list):
        raise SnapshotError(
            f"iam/{key}.json has no Operations list; regenerate the snapshot with "
            "scripts/refresh_agentcore_data.py"
        )
    operations = {
        str(raw["Name"]): IamOperation(
            service=key,
            name=str(raw["Name"]),
            authorized_actions=tuple(
                AuthorizedAction(
                    service=str(entry["Service"]),
                    name=str(entry["Name"]),
                    context=tuple(
                        sorted(
                            (str(name), tuple(str(value) for value in values))
                            for name, values in (entry.get("Context") or {}).items()
                        )
                    ),
                )
                for entry in raw.get("AuthorizedActions") or []
            ),
        )
        for raw in listed
    }
    return _Service(key, actions, resources, operations, _names(data.get("ConditionKeys")))


def _split_action(action: str) -> tuple[str, str]:
    service, separator, name = action.partition(":") if isinstance(action, str) else ("", "", "")
    if not separator or not service or not name or "*" in action or "?" in action:
        raise ActionNameError(
            f"not an IAM action of the form service:Action without wildcards: {action!r}"
        )
    return service, name


def iam_action(action: str) -> IamAction | None:
    """The reference entry of ``service:Action``, compared case-insensitively as IAM does.

    Returns None when the service is vendored and has no such action. Raises
    ``UnknownServiceError`` when the service is not vendored, because the
    snapshot then cannot answer, and ``ActionNameError`` (a ``SnapshotError`` and
    a ``ValueError``) for a wildcard or a name without a service prefix.
    """
    service, name = _split_action(action)
    return _service(service).actions.get(name.lower())


def is_known_action(action: str) -> bool:
    """Whether ``service:Action`` is in the vendored reference; see ``iam_action`` for errors."""
    return iam_action(action) is not None


def iam_actions(service: str) -> tuple[IamAction, ...]:
    """Every action of a vendored service, sorted by name."""
    return tuple(sorted(_service(service).actions.values(), key=lambda action: action.name))


def iam_resource_type(service: str, name: str) -> IamResourceType | None:
    """One resource type of a vendored service, with its ARN formats."""
    return _service(service).resources.get(name)


def iam_resource_types(service: str) -> tuple[IamResourceType, ...]:
    return tuple(sorted(_service(service).resources.values(), key=lambda resource: resource.name))


def iam_condition_keys(service: str) -> tuple[str, ...]:
    return _service(service).condition_keys


def action_scope(action: str) -> ActionScope:
    """Which resource types ``service:Action`` applies to.

    The three answers are told apart by ``ActionScope.scoping``: an action the
    vendored reference does not list is ``UNKNOWN``, never "applies to ``*``
    only", which is what ``WILDCARD_ONLY`` says of an action that is listed
    without resource types. Raises as ``iam_action`` does.
    """
    entry = iam_action(action)
    if entry is None:
        return ActionScope(action, ActionScoping.UNKNOWN)
    if not entry.resource_types:
        return ActionScope(entry.qualified_name, ActionScoping.WILDCARD_ONLY)
    resources = _service(entry.service).resources
    return ActionScope(
        entry.qualified_name,
        ActionScoping.RESOURCE_TYPES,
        tuple(resources[name] for name in entry.resource_types),
    )


def iam_operation(service: str, name: str) -> IamOperation | None:
    """One API operation of a vendored service, with the IAM actions that authorize it.

    Returns None when the reference of the service lists no such operation, which is
    the case for actions that no API operation of that name stands behind, such as
    ``ConnectBrowserAutomationStream``. An operation that is listed without authorizing
    actions is returned with ``actions_published`` False. Raises ``UnknownServiceError``
    when the service is not vendored.
    """
    return _service(service).operations.get(name)


def iam_operations(service: str) -> tuple[IamOperation, ...]:
    """Every API operation of a vendored service, sorted by name."""
    return tuple(sorted(_service(service).operations.values(), key=lambda op: op.name))


# ---------------------------------------------------------------------------
# AWS managed policies
# ---------------------------------------------------------------------------


class ManagedPolicyStatus(str, Enum):
    VENDORED = "vendored"
    """The full document is vendored."""
    INDEXED = "indexed"
    """Only the name is known, with whether the document holds a Deny."""
    UNKNOWN = "unknown"
    """The snapshot knows nothing about the policy. It may be customer managed, newer than
    the snapshot, or an AWS managed policy that the reference guide does not list. It says
    nothing about what the policy allows or denies."""


@dataclass(frozen=True)
class ManagedPolicy:
    """A vendored AWS managed policy."""

    name: str
    arn: str
    version: str
    created: str
    edited: str
    document_json: str

    @property
    def document(self) -> dict[str, Any]:
        """The policy document; a new object on every call, so callers may change it."""
        document: dict[str, Any] = json.loads(self.document_json)
        return document


@dataclass(frozen=True)
class ManagedPolicyLookup:
    """The answer for one managed policy name or ARN."""

    name: str
    status: ManagedPolicyStatus
    policy: ManagedPolicy | None
    has_deny: bool | None
    """Whether the current version holds a Deny statement. None when the policy is unknown:
    it may hold one, so None must not be read as False."""
    index_date: str
    """The day the index and the documents were read from AWS."""


@lru_cache(maxsize=1)
def _managed_policy_index() -> dict[str, bool]:
    data = _snapshot_json(_only_file("managed-policy-index").path)
    index: dict[str, bool] = {}
    for key, flag in (("allow_only", False), ("has_deny", True)):
        names = data.get(key)
        if not isinstance(names, list):
            raise SnapshotError(f"the managed policy index has no {key} list")
        for name in names:
            if str(name) in index:
                raise SnapshotError(f"the managed policy index lists {name} twice")
            index[str(name)] = flag
    return index


def managed_policy_index_date() -> str:
    return _only_file("managed-policy-index").retrieved


def managed_policy_names() -> tuple[str, ...]:
    """The AWS managed policies the index knows, sorted.

    These are the policies of AWS's managed policy reference guide on the day in
    ``managed_policy_index_date``, not every AWS managed policy; see ``managed_policy``.
    """
    return tuple(sorted(_managed_policy_index()))


def vendored_managed_policies() -> tuple[str, ...]:
    """The policies whose full document is vendored, sorted."""
    prefix, suffix = "managed_policies/documents/", ".json"
    return tuple(
        sorted(e.path[len(prefix) : -len(suffix)] for e in _paths_of_kind("managed-policy"))
    )


@cache
def _vendored_policy(name: str) -> ManagedPolicy:
    path = f"managed_policies/documents/{name}.json"
    data = _snapshot_json(path)
    document = data.get("document")
    if data.get("name") != name or not isinstance(document, dict):
        raise SnapshotError(f"{path} does not hold the policy {name}")
    return ManagedPolicy(
        name=name,
        arn=str(data.get("arn")),
        version=str(data.get("version")),
        created=str(data.get("created")),
        edited=str(data.get("edited")),
        document_json=json.dumps(document, sort_keys=True),
    )


def _policy_name(name_or_arn: str) -> tuple[str | None, str | None]:
    """The policy name and, for an ARN, the path and name after ``policy/``.

    The name is None when the ARN is not that of an AWS managed policy.
    """
    if not name_or_arn.startswith("arn:"):
        return name_or_arn, None
    found = _MANAGED_POLICY_ARN_RE.fullmatch(name_or_arn)
    if found is None or found.group("account") != "aws":
        return None, None
    rest = found.group("rest")
    return rest.rsplit("/", 1)[-1], rest


def managed_policy(name_or_arn: str) -> ManagedPolicyLookup:
    """Look up an AWS managed policy by name or by ARN, with any path.

    A policy that is vendored comes with its document. One that is only in the
    index comes with ``has_deny``. Anything else, including the ARN of a
    customer managed policy, is ``UNKNOWN`` with ``has_deny`` None.

    The index is not a list of every AWS managed policy. It holds the policies
    that AWS's managed policy reference guide lists on the retrieval date. The
    guide leaves out policies AWS has deprecated, which stay attached where
    they already are, and a few that AWS keeps out of it, among them the
    root-task policies (``IAMAuditRootUserCredentials`` and four more), which
    hold Deny statements. A public tracker of the IAM API listed 63 names more
    than the guide on 2026-11-21.

    So a caller must read ``UNKNOWN`` as "the statements cannot be seen", never
    as "customer managed", "grants nothing" or "holds no Deny":

    - the policy contributes no reach that can be reported as definite, and the
      role it is attached to is reported as not fully evaluated;
    - what the role's other policies allow is at most conditional, because the
      unseen policy may deny it;
    - ``has_deny`` is None, which is not False.
    """
    date = managed_policy_index_date()
    unknown = ManagedPolicyLookup(str(name_or_arn), ManagedPolicyStatus.UNKNOWN, None, None, date)
    name, arn_rest = _policy_name(name_or_arn) if isinstance(name_or_arn, str) else (None, None)
    index = _managed_policy_index()
    if name is None or name not in index:
        return unknown
    if name in vendored_managed_policies():
        policy = _vendored_policy(name)
        if arn_rest is not None and policy.arn.split(":policy/", 1)[-1] != arn_rest:
            return unknown  # the right name under a path AWS does not use for it
        return ManagedPolicyLookup(name, ManagedPolicyStatus.VENDORED, policy, index[name], date)
    return ManagedPolicyLookup(name, ManagedPolicyStatus.INDEXED, None, index[name], date)

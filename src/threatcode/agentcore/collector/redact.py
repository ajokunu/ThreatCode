"""Building the kept answer of a call, and replacing account and organization ids.

``redact_answer`` builds a new answer from the keep-list of an operation: it walks
the keep tree, never the answer, so a field that is not on the keep-list is never
read into the output, whatever its name or depth. Each kept leaf is normalized for
its ``LeafKind``. A value that does not fit its kind is withheld: it is left out and
its path is recorded, so the analysis sees an unknown and never an absence; a
withheld item of a list is written as ``null`` so that the other items keep their
index. A field the answer does not hold is simply not there.

An environment map (``LeafKind.ENVIRONMENT``) is built in two steps, because a value
may name a resource that a later call collects. ``redact_answer`` keeps the names and,
for each value that could be a name, an id or an ARN, only a keyed digest
(``Fingerprint``); every value starts out withheld. Once every call is made,
``resolve_environment`` keeps the values whose digest equals the digest of a resource
name collected in the run (``resource_names``) and leaves the others withheld. No raw
value outlives the call that returned it.

``check_kept`` is the same walk over an answer that was already kept, as a snapshot
file holds it: it raises unless every field is on the keep-list and every value is
in the form ``redact_answer`` writes.

``IdReplacer`` replaces account ids (twelve digits), organization ids (``o-``) and
organizational unit ids (``ou-``) one to one, so equal ids stay equal and different
ids stay different, which leaves the analysis unchanged.

No message of an exception raised here holds a value of the answer: only paths,
kinds and operation names.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Final
from urllib.parse import unquote

from threatcode.agentcore.collector.allowlist import (
    RESOURCE_NAMES,
    Leaf,
    LeafKind,
    ListOf,
    Node,
    OperationSpec,
    Struct,
    shown,
)
from threatcode.exceptions import ThreatCodeError

MAX_LIST_ITEMS: Final = 10_000
MAX_TEXT: Final = 4096
"""The longest ARN, identifier or image URI kept."""
MAX_CEDAR: Final = 200_000
MAX_DOCUMENT_CHARS: Final = 262_144
MAX_DOCUMENT_DEPTH: Final = 32
SECRET_CONDITION_KEYS: Final = frozenset({"aws:referer", "aws:useragent"})
"""Condition keys whose values are used as shared secrets in bucket policies."""
REPLACED: Final = "REDACTED"
MAX_ENVIRONMENT_VARIABLES: Final = 256
ENVIRONMENT_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
"""A variable name kept in an environment map; a map with any other name is withheld."""

JsonValue = object
"""A value decoded from JSON: dict, list, str, int, float, bool or None."""


class RedactionError(ThreatCodeError):
    """An answer or a kept answer that cannot be written; the message holds no value."""


_ARN = re.compile(
    r"arn:aws(?:-[a-z]+)*:[a-z0-9-]{1,64}:[a-z0-9-]{0,64}:(?:[0-9]{12}|aws)?:"
    r"[A-Za-z0-9_+=,.@:/$-]{1,4000}"
)
_ID = re.compile(r"[A-Za-z0-9_+=,.@:/~$-]{1,512}")
_ENUM = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_ECR_IMAGE = re.compile(
    r"[0-9]{12}\.dkr\.ecr(?:-fips)?\.[a-z0-9-]{1,32}\.amazonaws\.com(?:\.cn)?"
    r"/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|@sha256:[0-9a-f]{64})?"
)


class _Withheld:
    """A value present in the answer that does not fit its kind."""


WITHHELD: Final = _Withheld()
_ABSENT: Final = object()


class Fingerprint:
    """Keyed digests of text, under a key drawn for one run that is never written.

    Two texts have the same digest only when they are equal, so an environment value
    can be compared with the resource names of the run after the value is gone. The
    key lives in this object only; without it a digest says nothing of its text.
    """

    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)

    def __call__(self, text: str) -> bytes:
        return hmac.new(self._key, text.encode("utf-8"), hashlib.sha256).digest()

    def __repr__(self) -> str:
        return "Fingerprint()"


@dataclass(frozen=True)
class PendingValue:
    """An environment value that may be kept: where it goes, and its digest only."""

    path: str
    """The withheld path of the value: the map's path, a dot and the variable name."""
    digest: bytes

    def __repr__(self) -> str:
        return f"PendingValue({self.path!r})"


@dataclass(frozen=True)
class RedactedAnswer:
    """The kept answer of one call, or of one page of a paged call."""

    data: dict[str, JsonValue]
    withheld: tuple[str, ...] = ()
    """The paths of values the answer held that did not fit their kind. An environment
    value that ``resolve_environment`` has not yet kept is withheld too, so that an
    answer written before that step loses the value and never shows it absent."""
    pending: tuple[PendingValue, ...] = ()
    """Environment values that ``resolve_environment`` may still keep; each path is
    also in ``withheld``."""


def redact_answer(
    spec: OperationSpec,
    answer: Mapping[str, object],
    *,
    fingerprint: Fingerprint | None = None,
) -> RedactedAnswer:
    """Build the kept answer of ``spec``'s operation from the raw ``answer``.

    ``answer`` is what botocore returned. Policy documents may come as JSON text,
    URL-encoded JSON text or, after botocore's IAM handler, already decoded. Without
    a ``fingerprint`` every environment value is withheld for good; with one, the
    values that could name a resource become ``pending`` (see the module's text).
    """
    if not isinstance(answer, Mapping):
        raise RedactionError(f"{spec.service} {spec.operation}: the answer is not a structure")
    walk = _Walk(fingerprint)
    data = _struct(spec.tree, answer, "", walk)
    return RedactedAnswer(data, tuple(walk.withheld), tuple(walk.pending))


class _Walk:
    """What one walk of an answer collects besides the kept data."""

    def __init__(self, fingerprint: Fingerprint | None) -> None:
        self.fingerprint = fingerprint
        self.withheld: list[str] = []
        self.pending: list[PendingValue] = []


def _struct(
    tree: Struct, value: Mapping[str, object], where: str, walk: _Walk
) -> dict[str, JsonValue]:
    kept: dict[str, JsonValue] = {}
    for name, node in tree.members.items():
        raw = value.get(name, _ABSENT) if isinstance(value, Mapping) else _ABSENT
        if raw is _ABSENT or raw is None:
            continue
        path = f"{where}{name}"
        siblings = value
        result = _node(node, raw, path, walk, siblings)
        if result is WITHHELD:
            walk.withheld.append(path)
        elif result is not _ABSENT:
            kept[name] = result
    return kept


def _node(
    node: Node, raw: object, path: str, walk: _Walk, siblings: Mapping[str, object]
) -> object:
    if isinstance(node, Struct):
        if not isinstance(raw, Mapping):
            return WITHHELD
        return _struct(node, raw, f"{path}.", walk)
    if isinstance(node, ListOf):
        if not isinstance(raw, (list, tuple)) or len(raw) > MAX_LIST_ITEMS:
            return WITHHELD
        items: list[JsonValue] = []
        for index, item in enumerate(raw):
            where = f"{path}[{index}]"
            if isinstance(node.item, Leaf) and node.item.kind is not LeafKind.ENVIRONMENT:
                result = _leaf(node.item, item, {})
            else:
                result = _node(node.item, item, where, walk, {})
            if result is WITHHELD:
                # Hold the place, so that every index names the item it named in the answer
                walk.withheld.append(where)
                items.append(None)
            elif result is not _ABSENT:
                items.append(result)
        return items
    if node.kind is LeafKind.ENVIRONMENT:
        return _environment(raw, path, walk)
    return _leaf(node, raw, siblings)


def _could_name_a_resource(value: object) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= MAX_TEXT
        and (_ARN.fullmatch(value) is not None or _ID.fullmatch(value) is not None)
    )


def _environment(raw: object, path: str, walk: _Walk) -> object:
    """An environment map: the names kept, every value withheld or pending.

    The map is withheld whole when it is not a map of text, is too long, or holds a
    name that is not a plain identifier, so that no withheld path is ambiguous. No
    value is kept here: a value is kept only by ``resolve_environment``.
    """
    if not isinstance(raw, Mapping) or len(raw) > MAX_ENVIRONMENT_VARIABLES:
        return WITHHELD
    if not all(isinstance(name, str) and ENVIRONMENT_NAME.fullmatch(name) for name in raw):
        return WITHHELD
    for name, value in raw.items():
        where = f"{path}.{name}"
        walk.withheld.append(where)
        if walk.fingerprint is not None and _could_name_a_resource(value):
            if not isinstance(value, str):
                raise TypeError(f"{where}: only text can name a resource")
            walk.pending.append(PendingValue(where, walk.fingerprint(value)))
    return {}


def _leaf(leaf: Leaf, raw: object, siblings: Mapping[str, object]) -> object:
    """The kept form of one leaf: a value, ``WITHHELD`` or ``_ABSENT``."""
    kind = leaf.kind
    if kind is LeafKind.ENVIRONMENT:  # pragma: no cover - _node handles every map
        return WITHHELD
    if kind is LeafKind.PRESENCE:
        if raw is None or (isinstance(raw, (list, tuple, str)) and len(raw) == 0):
            return _ABSENT
        return True
    if kind is LeafKind.BOOL:
        return raw if isinstance(raw, bool) else WITHHELD
    if kind is LeafKind.INT:
        if type(raw) is int and -(2**53) <= raw <= 2**53:
            return raw
        return WITHHELD
    if kind is LeafKind.POLICY_DOCUMENT:
        return _document(raw)
    if not isinstance(raw, str):
        return WITHHELD
    if kind is LeafKind.CEDAR:
        return raw if 0 < len(raw) <= MAX_CEDAR else WITHHELD
    if len(raw) > MAX_TEXT:
        return WITHHELD
    pattern = {
        LeafKind.ARN: _ARN,
        LeafKind.ID: _ID,
        LeafKind.NAME_IN_ARN: _ID,
        LeafKind.ENUM: _ENUM,
        LeafKind.ECR_IMAGE: _ECR_IMAGE,
    }[kind]
    if pattern.fullmatch(raw) is None:
        return WITHHELD
    if kind is LeafKind.NAME_IN_ARN:
        # A keep-list entry of this kind always names its sibling; without one the name
        # cannot be checked against an ARN and is withheld
        arn = siblings.get(leaf.arn_sibling) if leaf.arn_sibling is not None else None
        if not isinstance(arn, str) or _ARN.fullmatch(arn) is None:
            return WITHHELD
        if not arn.endswith(f"/{raw}"):
            return WITHHELD
    return raw


# ---------------------------------------------------------------------------
# Policy documents
# ---------------------------------------------------------------------------


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found: dict[str, object] = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("duplicate key")
        found[key] = value
    return found


def _decode(text: str) -> object:
    if len(text) > MAX_DOCUMENT_CHARS * 3:
        return WITHHELD
    for candidate in (text, unquote(text)):
        try:
            return json.loads(candidate, object_pairs_hook=_reject_duplicates)
        except (ValueError, RecursionError):
            continue
    return WITHHELD


def _document(raw: object) -> object:
    value = _decode(raw) if isinstance(raw, str) else raw
    if not isinstance(value, Mapping):
        return WITHHELD
    copied = _json_copy(value, 0)
    if not isinstance(copied, dict):
        return WITHHELD
    try:
        size = len(json.dumps(copied, separators=(",", ":")))
    except (ValueError, RecursionError):  # pragma: no cover - _json_copy bounds both
        return WITHHELD
    if size > MAX_DOCUMENT_CHARS:
        return WITHHELD
    _replace_secret_conditions(copied)
    return copied


def _json_copy(value: object, depth: int) -> object:
    """A copy made of JSON types only, or ``WITHHELD`` if the value is not JSON."""
    if depth > MAX_DOCUMENT_DEPTH:
        return WITHHELD
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value if -(2**53) <= value <= 2**53 else WITHHELD
    if isinstance(value, float):
        return value if value == value and abs(value) != float("inf") else WITHHELD
    if isinstance(value, (list, tuple)):
        items = [_json_copy(item, depth + 1) for item in value]
        return WITHHELD if any(item is WITHHELD for item in items) else items
    if isinstance(value, Mapping):
        copied: dict[str, object] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                return WITHHELD
            inner = _json_copy(item, depth + 1)
            if inner is WITHHELD:
                return WITHHELD
            copied[key] = inner
        return copied
    return WITHHELD


def _replace_secret_conditions(document: dict[str, object]) -> None:
    statements = document.get("Statement")
    for statement in statements if isinstance(statements, list) else [statements]:
        if not isinstance(statement, dict):
            continue
        conditions = statement.get("Condition")
        if not isinstance(conditions, dict):
            continue
        for block in conditions.values():
            if not isinstance(block, dict):
                continue
            for key in list(block):
                if key.lower() in SECRET_CONDITION_KEYS:
                    current = block[key]
                    block[key] = (
                        [REPLACED for _ in current] if isinstance(current, list) else REPLACED
                    )


# ---------------------------------------------------------------------------
# Checking a kept answer
# ---------------------------------------------------------------------------


def check_kept(spec: OperationSpec, data: Mapping[str, object], withheld: tuple[str, ...]) -> None:
    """Raise ``RedactionError`` unless ``data`` is a kept answer of ``spec``'s operation.

    Every key must be on the keep-list and every value in the form that
    ``redact_answer`` writes; every withheld path must name a kept field that the
    data does not hold.
    """
    where = f"{spec.service} {spec.operation}"
    if not isinstance(withheld, tuple) or not all(isinstance(path, str) for path in withheld):
        raise RedactionError(f"{where}: the withheld paths are not a list of text")
    _check_struct(spec.tree, data, "", where, frozenset(withheld))
    if len(set(withheld)) != len(withheld):
        raise RedactionError(f"{where}: a withheld path is listed twice")
    for path in withheld:
        if not isinstance(path, str) or not _withheld_path_fits(spec.tree, path):
            raise RedactionError(f"{where}: a withheld path is not on the keep-list")
        problem = _withheld_place(data, path)
        if problem is not None:
            raise RedactionError(f"{where}: the withheld path {shown(path)} {problem}")


def _check_struct(
    tree: Struct, data: object, path: str, where: str, withheld: frozenset[str]
) -> None:
    if not isinstance(data, Mapping):
        raise RedactionError(f"{where}: {path or 'the answer'} is not a structure")
    for name, value in data.items():
        node = tree.members.get(name) if isinstance(name, str) else None
        if node is None:
            raise RedactionError(f"{where}: {shown(f'{path}{name}')} is not on the keep-list")
        _check_node(node, value, f"{path}{name}", where, data, withheld)


def _check_node(
    node: Node,
    value: object,
    path: str,
    where: str,
    siblings: Mapping[str, object],
    withheld: frozenset[str],
) -> None:
    if isinstance(node, Struct):
        _check_struct(node, value, f"{path}.", where, withheld)
        return
    if isinstance(node, ListOf):
        if not isinstance(value, list) or len(value) > MAX_LIST_ITEMS:
            raise RedactionError(f"{where}: {path} is not a list of at most {MAX_LIST_ITEMS}")
        for index, item in enumerate(value):
            at = f"{path}[{index}]"
            if item is None:
                if at not in withheld:
                    raise RedactionError(f"{where}: {at} is null but not withheld")
                continue
            _check_node(node.item, item, at, where, {}, withheld)
        return
    if node.kind is LeafKind.ENVIRONMENT:
        _check_environment(value, path, where)
        return
    kept = _leaf(node, value, siblings)
    if kept is WITHHELD or kept is _ABSENT or kept != value or type(kept) is not type(value):
        raise RedactionError(f"{where}: {path} does not hold a kept {node.kind.value} value")


def _check_environment(value: object, path: str, where: str) -> None:
    """A kept environment map: plain names, each value one that could name a resource.

    Whether a value equals a resource name of the run is checked when the snapshot is
    written (``resolve_environment``); a file read later is checked for its form.
    """
    if not isinstance(value, dict) or len(value) > MAX_ENVIRONMENT_VARIABLES:
        raise RedactionError(f"{where}: {path} is not an environment map")
    for name, item in value.items():
        if not isinstance(name, str) or ENVIRONMENT_NAME.fullmatch(name) is None:
            raise RedactionError(f"{where}: {path} holds a name that is not kept")
        if not _could_name_a_resource(item):
            raise RedactionError(f"{where}: {path} holds a value that is not kept")


_INDEX = re.compile(r"\[[0-9]{1,6}\]")


def _withheld_path_fits(tree: Struct, path: str) -> bool:
    node: Node = tree
    segments = path.split(".")
    for position, segment in enumerate(segments):
        if isinstance(node, Leaf) and node.kind is LeafKind.ENVIRONMENT:
            # One variable of a map: its name, and nothing below it
            return position == len(segments) - 1 and ENVIRONMENT_NAME.fullmatch(segment) is not None
        name, _, rest = segment.partition("[")
        if not isinstance(node, Struct) or name not in node.members:
            return False
        node = node.members[name]
        indexes = _INDEX.findall(f"[{rest}") if rest else []
        if rest and "".join(indexes) != f"[{rest}":
            return False
        if len(indexes) > 1:
            return False
        if indexes:
            if not isinstance(node, ListOf):
                return False
            node = node.item
    return True


def _withheld_place(data: Mapping[str, object], path: str) -> str | None:
    """What is wrong with a withheld path of a kept answer, or None.

    ``redact_answer`` records a withheld value inside a structure or an item that it
    keeps, and a withheld item of a list as ``null`` at its index (review V1, W-6). So
    every structure and item on the way must be in the answer, an index must fall
    inside its list and name a ``null`` there, and a withheld member must not hold a
    value: a path under another withheld path, or past the end of its list, is not one
    redaction writes.
    """
    current: object = data
    segments = path.split(".")
    for position, segment in enumerate(segments):
        last = position == len(segments) - 1
        name, _, rest = segment.partition("[")
        if not isinstance(current, Mapping):
            return "lies under a value that is not a structure"
        if not rest:
            if last:
                return "also holds a value" if name in current else None
            if name not in current:
                return "lies under a part the answer does not hold"
            current = current[name]
            continue
        items = current.get(name)
        if not isinstance(items, list):
            return "names an item of a list the answer does not hold"
        index = int(rest.rstrip("]"))
        if index >= len(items):
            return "names an item past the end of its list"
        if last:
            return None if items[index] is None else "also holds a value"
        current = items[index]
        if current is None:
            return "lies under an item that is withheld"
    return None  # pragma: no cover - the last segment returns


# ---------------------------------------------------------------------------
# Environment values that name a resource of the run
# ---------------------------------------------------------------------------


def resource_names(spec: OperationSpec, data: Mapping[str, object]) -> Iterator[str]:
    """The names, ids and ARNs of the resources a kept answer of ``spec`` collects."""
    paths = RESOURCE_NAMES.get(spec.key, frozenset())
    for path in sorted(paths):
        yield from texts_at(data, path)


def texts_at(data: Mapping[str, object], path: str) -> Iterator[str]:
    """Every text a kept answer holds at a keep path (``a[].b``), in order."""
    yield from _texts_at(data, path.split("."))


def _texts_at(value: object, segments: list[str]) -> Iterator[str]:
    if not segments:
        if isinstance(value, str):
            yield value
        return
    head, rest = segments[0], segments[1:]
    name, listed = (head[:-2], True) if head.endswith("[]") else (head, False)
    if not isinstance(value, Mapping) or name not in value:
        return
    inner = value[name]
    if listed:
        for item in inner if isinstance(inner, list) else []:
            yield from _texts_at(item, rest)
    else:
        yield from _texts_at(inner, rest)


def bucket_arn(partition: str, name: str) -> str:
    """The ARN of a bucket, built from its name as ListBuckets gives it."""
    return f"arn:{partition}:s3:::{name}"


def table_arn(partition: str, region: str, account: str, name: str) -> str:
    """The ARN of a table, built from its name as ListTables gives it."""
    return f"arn:{partition}:dynamodb:{region}:{account}:table/{name}"


def collected_names(
    answers: Iterable[tuple[OperationSpec, Mapping[str, object]]],
    *,
    partition: str,
    region: str,
    account: str,
) -> list[str]:
    """Every name, id and ARN of a resource the kept answers collect, of the kinds an
    agent can own (``RESOURCE_NAMES``): never of a role, a policy, a runtime, a harness
    or a gateway.

    The ARNs of buckets and tables, which their listings name only, are built from
    the names, as the collector builds them for the next call. An environment value
    is kept only when it equals one of these (amendment A4 of the plan).
    """
    names: list[str] = []
    for spec, data in answers:
        names += resource_names(spec, data)
        if spec.key == ("s3", "ListBuckets"):
            names += [bucket_arn(partition, name) for name in texts_at(data, "Buckets[].Name")]
        if spec.key == ("dynamodb", "ListTables"):
            names += [
                table_arn(partition, region, account, name)
                for name in texts_at(data, "TableNames[]")
            ]
    return names


def known_digests(names: Iterable[str], fingerprint: Fingerprint) -> dict[bytes, str]:
    """The digest of each resource name, mapped back to the name."""
    return {fingerprint(name): name for name in names if _could_name_a_resource(name)}


def resolve_environment(redacted: RedactedAnswer, known: Mapping[bytes, str]) -> RedactedAnswer:
    """Keep each pending environment value whose digest is that of a resource name.

    ``known`` maps digests to the resource names of the run (``known_digests``). A
    kept value is written as the resource name it equals; every other pending value
    stays withheld. The answer that comes back has nothing pending.
    """
    if not redacted.pending:
        return redacted
    data = copy.deepcopy(redacted.data)
    kept: set[str] = set()
    for value in redacted.pending:
        name = known.get(value.digest)
        if name is None:
            continue
        map_path, _, variable = value.path.rpartition(".")
        target = _map_at(data, map_path)
        if target is None:  # pragma: no cover - redact_answer writes every map it names
            continue
        target[variable] = name
        kept.add(value.path)
    withheld = tuple(path for path in redacted.withheld if path not in kept)
    return RedactedAnswer(data, withheld)


def _map_at(data: dict[str, JsonValue], path: str) -> dict[str, JsonValue] | None:
    current: object = data
    for segment in path.split("."):
        name, _, rest = segment.partition("[")
        if not isinstance(current, dict) or name not in current:
            return None
        current = current[name]
        if rest:
            index = int(rest.rstrip("]"))
            if not isinstance(current, list) or index >= len(current):
                return None
            current = current[index]
    return current if isinstance(current, dict) else None


# ---------------------------------------------------------------------------
# Account and organization ids
# ---------------------------------------------------------------------------

_IDS = re.compile(
    r"(?P<ou>(?<![A-Za-z0-9-])ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}(?![a-z0-9]))"
    r"|(?P<org>(?<![A-Za-z0-9-])o-[a-z0-9]{10,32}(?![a-z0-9]))"
    r"|(?P<account>(?<![0-9])[0-9]{12}(?![0-9]))"
)
_FORMS: Final[Mapping[str, Callable[[int], str]]] = {
    "account": lambda n: f"{n:012d}",
    "org": lambda n: f"o-{n:010d}",
    "ou": lambda n: f"ou-0000-{n:08d}",
}


class IdReplacer:
    """Replaces every account, organization and OU id one to one.

    Build it from every string of what is to be written (``collect``), then
    ``replace``. Ids are numbered in the order they are first seen, from
    ``000000000000``, ``o-0000000000`` and ``ou-0000-00000000``. An id that equals
    one of the replacements in use is refused, since the output could then not be
    told apart from an input that held the replacement.
    """

    def __init__(self) -> None:
        self._mapping: dict[str, str] = {}
        self._counts: dict[str, int] = dict.fromkeys(_FORMS, 0)

    def collect(self, text: str) -> None:
        for match in _IDS.finditer(text):
            found = match.group(0)
            if found in self._mapping:
                continue
            group = match.lastgroup
            if group is None:
                raise TypeError("every alternative of the account id pattern is a named group")
            self._mapping[found] = _FORMS[group](self._counts[group])
            self._counts[group] += 1

    def check(self) -> None:
        if set(self._mapping) & set(self._mapping.values()):
            raise RedactionError(
                "an account or organization id in the snapshot equals one of the ids that "
                "replace them; run again with --keep-account-ids"
            )

    def replace(self, text: str) -> str:
        return _IDS.sub(lambda match: self._mapping[match.group(0)], text)

    @property
    def count(self) -> int:
        return len(self._mapping)


def _numeric_account(value: object) -> bool:
    """A JSON number that reads as an account id: policies take 123456789012 as text."""
    return type(value) is int and 10**11 <= value < 10**12


def strings(value: object) -> Iterator[str]:
    """Every string of a JSON value, keys included, in document order.

    A number of twelve digits is yielded as its text, since a policy reads it so.
    """
    stack: list[object] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            yield current
        elif _numeric_account(current):
            yield str(current)
        elif isinstance(current, Mapping):
            for key, item in reversed(list(current.items())):
                stack.append(item)
                stack.append(key)
        elif isinstance(current, (list, tuple)):
            stack.extend(reversed(current))


def replace_strings(value: object, change: Callable[[str], str]) -> object:
    """A copy of a JSON value with ``change`` applied to every string, keys included.

    A number of twelve digits is changed as text and written as text, so that an
    account id written as a number is replaced like every other spelling of it.
    """
    if isinstance(value, str):
        return change(value)
    if _numeric_account(value):
        return change(str(value))
    if isinstance(value, Mapping):
        return {change(key): replace_strings(item, change) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [replace_strings(item, change) for item in value]
    return value

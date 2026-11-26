"""The snapshot file the collector writes: ``threatcode.agentcore.snapshot`` version 1.

A snapshot holds:

- ``source``: what was collected and with what (Region, partition, account,
  ThreatCode and botocore versions, collection time, whether account ids were
  replaced);
- ``calls``: one entry per call, in the order they were made, each with its
  parameters and one outcome: ``ok`` or ``truncated`` with the kept pages, or
  ``absent``, ``denied``, ``throttled`` or ``failed`` with an error code, or
  ``not_made`` with the reason the collector did not make a call it would have made.

It holds no caller identity, no request ids, no error messages and no tags.

A snapshot file is input like any other. ``load_snapshot`` bounds its size and
nesting before it decodes it, refuses duplicate keys, validates it strictly, and
checks every call against the allowlist: the operation must be allowed, the
parameters must fit the spec, and every kept page must be in the form
``redact_answer`` writes, with no field that is not on the keep-list. Loading never
executes anything and never opens a path the file names.
"""

from __future__ import annotations

import json
import typing
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated, Final, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    ValidationError,
    field_validator,
    model_validator,
)

from threatcode.agentcore.collector.allowlist import (
    SCOPE_REFUSALS,
    AllowlistError,
    Matching,
    OperationSpec,
    Scope,
    missing_required,
    needed_withheld,
    shown,
    spec_for,
)
from threatcode.agentcore.collector.redact import (
    IdReplacer,
    RedactedAnswer,
    RedactionError,
    check_kept,
    redact_answer,
    replace_strings,
    strings,
)
from threatcode.exceptions import ThreatCodeError

FORMAT: Final = "threatcode.agentcore.snapshot"
VERSION: Final = 1
MAX_SNAPSHOT_BYTES: Final = 256 * 1024 * 1024
"""The largest snapshot file, the one limit of its size: the collector writes none larger,
and ``load_snapshot`` and ``threatcode scan`` read every one up to it, though a scan
reads no other input over 50 MB (review V4b, J-2). Each says it in the words of
``beyond_the_limit``. The size was chosen by measuring the memory of a scan, which
grows with the file (docs/agentcore.md, "Scanning a deployed account")."""
MAX_DEPTH: Final = 64

_STRICT = ConfigDict(strict=True, frozen=True, extra="forbid")
ErrorCode = Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_.]{0,127}$")]
"""An AWS error code or an exception class name; never a message."""
Parameter = str | int | bool | tuple[str, ...]


class SnapshotError(ThreatCodeError):
    """A snapshot file that cannot be read; the message holds no value of the file."""


def beyond_the_limit(size: int) -> str | None:
    """None for a snapshot of ``size`` bytes that is within ``MAX_SNAPSHOT_BYTES``; else
    the size and the limit, in the words that the collector, the loader and the scan
    each say it in."""
    if size <= MAX_SNAPSHOT_BYTES:
        return None
    return (
        f"{size} bytes, more than the limit of a snapshot, {MAX_SNAPSHOT_BYTES} bytes "
        f"({MAX_SNAPSHOT_BYTES / 2**20:g} MiB)"
    )


class Source(BaseModel):
    """What was collected, where and with what."""

    model_config = _STRICT

    region: Annotated[str, Field(pattern=r"^[a-z]{2}(-[a-z]+)+-[0-9]$")]
    partition: Annotated[str, Field(pattern=r"^aws(-[a-z]+)*$")]
    account: Annotated[str, Field(pattern=r"^[0-9]{12}$")]
    """The account that was read; replaced like every other account id unless
    ``account_ids`` is ``kept``."""
    account_ids: Literal["replaced", "kept"]
    threatcode_version: Annotated[str, Field(pattern=r"^[0-9A-Za-z.+-]{1,64}$")]
    botocore_version: Annotated[str, Field(pattern=r"^[0-9A-Za-z.+-]{1,64}$")]
    collected_utc: Annotated[
        str, Field(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
    ]


class Page(BaseModel):
    """The kept answer of a call, or of one page of a paged call."""

    model_config = _STRICT

    data: dict[str, JsonValue]
    withheld: tuple[str, ...] = ()
    """Paths of values the answer held that did not fit their kind: unknown, not absent."""

    @classmethod
    def from_redacted(cls, redacted: RedactedAnswer) -> Page:
        return cls(data=redacted.data, withheld=redacted.withheld)  # type: ignore[arg-type]


class Ok(BaseModel):
    model_config = _STRICT

    outcome: Literal["ok"]
    pages: Annotated[tuple[Page, ...], Field(min_length=1)]


class Truncated(BaseModel):
    """A paged call stopped at a cap: the pages read are kept, the rest is unknown."""

    model_config = _STRICT

    outcome: Literal["truncated"]
    pages: tuple[Page, ...]
    cap: Literal["pages", "items"]


class Absent(BaseModel):
    """The thing asked for does not exist: one of the spec's absent codes."""

    model_config = _STRICT

    outcome: Literal["absent"]
    code: ErrorCode


class Denied(BaseModel):
    model_config = _STRICT

    outcome: Literal["denied"]
    code: ErrorCode


class Throttled(BaseModel):
    model_config = _STRICT

    outcome: Literal["throttled"]
    code: ErrorCode


class Failed(BaseModel):
    """Any other failure; only the error code or exception class is kept."""

    model_config = _STRICT

    outcome: Literal["failed"]
    code: ErrorCode


NotMadeReason = Literal[
    "region_unknown",
    "region_of_another_partition",
    "parameter_refused",
    "another_partition",
    "another_account",
    "another_region",
    "follow_up_refused",
    "version_unknown",
    "value_withheld",
    "value_missing",
]
"""Why the collector did not make a call it would have made:

- ``region_unknown``: the Region the call must go to (a bucket's) is not one botocore
  knows;
- ``region_of_another_partition``: that Region is of another partition than the run's;
- ``parameter_refused``: a value the call would carry (a bucket's name) is not one its
  spec allows;
- ``another_partition``, ``another_account``, ``another_region``: an ARN the call would
  carry (a Lambda function's, which a gateway target names) is of another partition,
  account or Region than the run's (``allowlist.Scope``);
- ``follow_up_refused``: AWS answered the call with a redirect, or botocore would have
  followed its answer with a request, that the guard does not permit; nothing of the
  answer is kept;
- ``version_unknown``: the version of a runtime that GetAgentRuntime must carry is not
  known, because no endpoint of the runtime names one, and an invoke without a qualifier
  goes to the runtime's default endpoint, so the collector cannot know which version is
  served. The call holds the runtime's id and no version (``check_not_made``);
- ``value_withheld``: a value of an earlier answer that the call would carry was withheld
  by redaction, or a list or a structure on the way to it was (``allowlist.FOLLOW_UPS``);
- ``value_missing``: an item of an earlier answer does not hold the value the call would
  carry. For both, the call holds the parameters that are known and not the one that is
  not (``check_not_made``).
"""
NOT_MADE_REASONS: Final[tuple[str, ...]] = typing.get_args(NotMadeReason)
VERSION_UNKNOWN: Final = "version_unknown"
VALUE_NOT_KNOWN: Final = frozenset({"value_withheld", "value_missing"})
"""The reasons of a call not made because a value it would carry is not known."""

ParameterKey = tuple[tuple[str, str], ...]
RecordKey = tuple[str, str, ParameterKey, str | None]


def parameter_key(parameters: Mapping[str, object]) -> ParameterKey:
    """The parameters of a call as a key: a list and a tuple are the same JSON array."""
    return tuple(sorted((name, json.dumps(value)) for name, value in parameters.items()))


def record_key(
    service: str, operation: str, parameters: Mapping[str, object], reason: str | None
) -> RecordKey:
    """What makes a record of a call the one record of that call in a snapshot.

    A call is made once, or recorded as not made once, so a record is the call itself:
    its operation and parameters, whatever its outcome (``reason`` is the reason of a
    call not made, None for one that was made). The one exception is a read not made
    because a value it would carry is not known (``VALUE_NOT_KNOWN``): it holds only the
    parameters that are known, so it stands for every read of the operation with those
    parameters whose value was withheld, or missing, and one of each reason can be
    recorded for the same parameters (``aws._Run.follow``). ``Snapshot`` refuses two
    records with one key, and the collector records each call by it.
    """
    kept = reason if reason in VALUE_NOT_KNOWN else None
    return (service, operation, parameter_key(parameters), kept)


_NOT_KNOWN: Final[Mapping[str, tuple[str, str, str]]] = MappingProxyType(
    {VERSION_UNKNOWN: ("bedrock-agentcore-control", "GetAgentRuntime", "agentRuntimeVersion")}
)
"""For a reason that a value a call must carry is not known: the one operation it is
given for, and the parameter that the call then does not hold."""


def check_not_made(spec: OperationSpec, reason: str, parameters: Mapping[str, object]) -> None:
    """Raise ``AllowlistError`` unless ``parameters`` are those a call of ``spec`` not
    made for ``reason`` holds; the one rule the loader and the collector both apply.

    - ``parameter_refused``: none, since the value that does not fit is not written;
    - a reason that a value is not known (``version_unknown``): only for its operation,
      with every parameter the spec requires but that one, which is not there;
    - ``value_withheld`` or ``value_missing``: the parameters that are known, which fit the
      spec, and at least one parameter the spec requires that is not there;
    - any other reason: the parameters the call would have carried, which fit the spec
      as for a call that is made.
    """
    where = f"{spec.service} {spec.operation}"
    if reason == "parameter_refused":
        if parameters:
            raise AllowlistError(
                f"{where}: a call not made for a parameter it could not carry holds no parameters"
            )
        return
    if reason in VALUE_NOT_KNOWN:
        missing = frozenset(
            name
            for name, rule in spec.parameters.items()
            if isinstance(rule, Matching) and rule.required and name not in parameters
        )
        if not missing:
            raise AllowlistError(
                f"{where}: a call not made for a value not known lacks the parameter it names"
            )
        spec.check_parameters(parameters, without=missing)
        return
    not_known = _NOT_KNOWN.get(reason)
    if not_known is None:
        spec.check_parameters(parameters)
        return
    service, operation, parameter = not_known
    if (spec.service, spec.operation) != (service, operation):
        raise AllowlistError(f"{where}: a call not made for {reason} is one of {operation}")
    spec.check_parameters(parameters, without=frozenset({parameter}))


@dataclass(frozen=True)
class NotKnown:
    """A value an earlier answer was to give that the kept page does not hold."""

    reason: Literal["value_withheld", "value_missing"]
    where: str
    """The concrete path of the place of the value, or of what holds it when that was
    withheld: ``runtimeEndpoints[1].agentRuntimeEndpointArn``."""


def values_at(
    data: Mapping[str, object], withheld: frozenset[str], path: str, optional: bool
) -> Iterator[str | NotKnown]:
    """Each value a kept page holds at a keep path, or why one is not known.

    A structure or a list the page does not hold, and was not withheld, names nothing:
    the resource has no such part. A value the page withheld, or a list or a structure
    on the way to it, is ``value_withheld``; a value missing from a structure or an item
    the page holds is ``value_missing``, unless the value is ``optional``. The one
    walk the collector derives its reads by (``aws._Run.follow``) and the converter
    names the unknown values by (``convert._Converter.not_known``).
    """
    yield from _walk_values(data, withheld, path.split("."), "", optional)


def _walk_values(
    value: object, withheld: frozenset[str], segments: list[str], at: str, optional: bool
) -> Iterator[str | NotKnown]:
    head, rest = segments[0], segments[1:]
    listed = head.endswith("[]")
    name = head[:-2] if listed else head
    where = f"{at}.{name}" if at else name
    if not isinstance(value, Mapping):
        yield NotKnown("value_withheld", at)
        return
    if name not in value:
        if where in withheld:
            yield NotKnown("value_withheld", where)
        elif not rest and not listed and not optional:
            yield NotKnown("value_missing", where)
        return
    inner = value[name]
    if not listed:
        if rest:
            yield from _walk_values(inner, withheld, rest, where, optional)
        else:
            yield inner if isinstance(inner, str) else NotKnown("value_withheld", where)
        return
    for index, item in enumerate(inner if isinstance(inner, list) else []):
        here = f"{where}[{index}]"
        if item is None:
            yield NotKnown("value_withheld", here)
        elif rest:
            yield from _walk_values(item, withheld, rest, here, optional)
        else:
            yield item if isinstance(item, str) else NotKnown("value_withheld", here)


class NotMade(BaseModel):
    """A call the collector decided not to make: what it would have read is unknown.

    The call's parameters are those it would have carried, which must fit the spec as
    for any call, except for ``parameter_refused``, whose call holds none: the value
    that does not fit is not written, and for ``version_unknown``, whose call holds all
    but the version that is not known (``check_not_made``)."""

    model_config = _STRICT

    outcome: Literal["not_made"]
    reason: NotMadeReason


Outcome = Annotated[
    Ok | Truncated | Absent | Denied | Throttled | Failed | NotMade,
    Field(discriminator="outcome"),
]


class Call(BaseModel):
    """One call: the operation, its parameters without paging, and its outcome."""

    model_config = _STRICT

    service: Annotated[str, Field(max_length=64)]
    operation: Annotated[str, Field(max_length=128)]
    parameters: dict[str, Parameter] = Field(default_factory=dict)
    result: Outcome

    @property
    def spec(self) -> OperationSpec:
        return spec_for(self.service, self.operation)

    @property
    def needed_withheld(self) -> tuple[str, ...]:
        """The values the analysis needs that redaction withheld from the kept pages, by
        keep path (``allowlist.NEEDED``): each leaves the collection incomplete."""
        result = self.result
        if not isinstance(result, (Ok, Truncated)):
            return ()
        found: dict[str, None] = {}
        for page in result.pages:
            found.update(dict.fromkeys(needed_withheld(self.spec, page.withheld)))
        return tuple(found)

    @property
    def missing_required(self) -> tuple[str, ...]:
        """The members botocore's model requires that a kept page leaves out where it holds
        their structure, of those the converter reads, by keep path
        (``allowlist.missing_required``): each leaves the collection incomplete, as a
        needed value withheld does (review V5b, 4)."""
        result = self.result
        if not isinstance(result, (Ok, Truncated)):
            return ()
        found: dict[str, None] = {}
        for page in result.pages:
            found.update(dict.fromkeys(missing_required(self.spec, page.data, page.withheld)))
        return tuple(found)

    @model_validator(mode="after")
    def _fits_the_allowlist(self) -> Call:
        try:
            spec = spec_for(self.service, self.operation)
            paging = spec.page_parameters & set(self.parameters)
            if paging:
                raise AllowlistError(
                    f"{self.service} {self.operation}: paging parameters are not recorded"
                )
            result = self.result
            if isinstance(result, NotMade):
                check_not_made(spec, result.reason, self.parameters)
            else:
                spec.check_parameters(self.parameters)
            if isinstance(result, (Ok, Truncated)):
                if not spec.paginated and (isinstance(result, Truncated) or len(result.pages) != 1):
                    raise AllowlistError(
                        f"{self.service} {self.operation}: an operation that is not paged "
                        "has exactly one page"
                    )
                for page in result.pages:
                    check_kept(spec, page.data, page.withheld)
            elif isinstance(result, Absent) and result.code not in spec.absent_codes:
                raise AllowlistError(
                    f"{self.service} {self.operation}: {result.code} does not mean absent"
                )
        except (AllowlistError, RedactionError) as exc:
            raise ValueError(str(exc)) from None
        return self


class Snapshot(BaseModel):
    """A snapshot file."""

    model_config = _STRICT

    format: Literal["threatcode.agentcore.snapshot"]
    version: Literal[1]
    source: Source
    calls: tuple[Call, ...]

    @field_validator("version", mode="before")
    @classmethod
    def _a_number(cls, value: object) -> object:
        """A ``Literal[1]`` takes ``true`` and ``1.0`` too, which equal 1 in Python."""
        if type(value) is not int:
            raise ValueError("the version is a whole number")
        return value

    @model_validator(mode="after")
    def _each_call_once(self) -> Snapshot:
        """No two records of one call (``record_key``): a collection writes one, and a
        converter that looked up one of two would read whichever came first."""
        first: dict[RecordKey, int] = {}
        for index, call in enumerate(self.calls):
            result = call.result
            reason = result.reason if isinstance(result, NotMade) else None
            earlier = first.setdefault(
                record_key(call.service, call.operation, call.parameters, reason), index
            )
            if earlier != index:
                # The service and the operation are on the allowlist (``Call``): no value
                # of the file is quoted
                raise ValueError(
                    f"calls[{earlier}] and calls[{index}] are two records of "
                    f"{call.service} {call.operation} with the same parameters; a "
                    "collection records each call once"
                )
        return self

    @model_validator(mode="after")
    def _within_the_scope_of_the_run(self) -> Snapshot:
        """Every ARN a call carries is of the source's partition, account and Region,
        but for a call not made because it is not; that one says so truly."""
        scope = Scope(self.source.partition, self.source.region, self.source.account)
        for call in self.calls:
            result = call.result
            if isinstance(result, NotMade) and result.reason == "parameter_refused":
                continue
            refused = scope.refusal(call.spec, call.parameters)
            expected = result.reason if isinstance(result, NotMade) else None
            if expected in SCOPE_REFUSALS or refused is not None:
                if refused != expected:
                    raise ValueError(
                        f"{call.service} {call.operation}: an ARN a call carries is "
                        "not of the account, Region and partition of the snapshot"
                        if expected is None
                        else f"{call.service} {call.operation}: a call not made for its "
                        "scope carries no ARN of that scope"
                    )
        return self

    @property
    def complete(self) -> bool:
        """True when every call is ``ok`` or ``absent``, no page withholds a value the
        analysis needs (``Call.needed_withheld``) and none leaves out a member the model
        requires (``Call.missing_required``). A call that was ``not_made`` leaves what it
        would have read unknown."""
        return all(
            isinstance(call.result, (Ok, Absent))
            and not call.needed_withheld
            and not call.missing_required
            for call in self.calls
        )


def page_from_answer(spec: OperationSpec, answer: Mapping[str, object]) -> Page:
    """The kept page of one raw answer: redaction, then the strict model."""
    return Page.from_redacted(redact_answer(spec, answer))


def replace_account_ids(snapshot: Snapshot) -> Snapshot:
    """The snapshot with every account, organization and OU id replaced one to one.

    Equal ids stay equal and different ids stay different across the whole
    snapshot: the source, the parameters and every kept page, policy documents
    and Cedar text included. Raises ``RedactionError`` when the snapshot's ids
    were already replaced or an id equals a replacement in use.
    """
    if snapshot.source.account_ids != "kept":
        raise RedactionError("the account ids of this snapshot are already replaced")
    dumped = snapshot.model_dump(mode="json")
    dumped["source"]["account_ids"] = "replaced"
    replacer = IdReplacer()
    for text in strings(dumped):
        replacer.collect(text)
    replacer.check()
    replaced = replace_strings(dumped, replacer.replace)
    return Snapshot.model_validate_json(json.dumps(replaced))


def dump_snapshot(snapshot: Snapshot) -> bytes:
    """The bytes of a snapshot file: ASCII JSON with a trailing newline."""
    return (
        json.dumps(snapshot.model_dump(mode="json"), indent=1, ensure_ascii=True) + "\n"
    ).encode("ascii")


def _depth(raw: bytes) -> int:
    """The deepest nesting of arrays and objects, counted without decoding."""
    deepest = depth = 0
    in_string = escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # quote
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):
            depth += 1
            deepest = max(deepest, depth)
        elif byte in (0x5D, 0x7D):
            depth -= 1
    return deepest


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found: dict[str, object] = {}
    for key, value in pairs:
        if key in found:
            raise SnapshotError("the snapshot file has a duplicate key")
        found[key] = value
    return found


def load_snapshot(raw: bytes) -> Snapshot:
    """Decode and validate the bytes of a snapshot file.

    Raises ``SnapshotError`` for a file that is too big, too deeply nested, not
    UTF-8 JSON, holds a duplicate key, or does not validate. The message names the
    problem and the place, never a value of the file.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise SnapshotError("a snapshot is read from bytes")
    beyond = beyond_the_limit(len(raw))
    if beyond is not None:
        raise SnapshotError(f"the snapshot file is {beyond}")
    if _depth(raw) > MAX_DEPTH:
        raise SnapshotError(f"the snapshot file is nested deeper than {MAX_DEPTH} levels")
    try:
        decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except SnapshotError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise SnapshotError(f"the snapshot file is not UTF-8 JSON ({type(exc).__name__})") from None
    if not isinstance(decoded, dict):
        raise SnapshotError("the snapshot file does not hold a JSON object")
    version = decoded.get("version")
    if decoded.get("format") != FORMAT or type(version) is not int or version != VERSION:
        # ``type`` and not ``==``: in Python ``True == 1`` and ``1.0 == 1``
        raise SnapshotError(f"not a {FORMAT} file of version {VERSION}")
    # The decoded tree served the checks above; the model is read from the bytes, and a
    # scan of a file at the limit should not hold two trees of it (review V4b, J-2)
    del decoded
    try:
        return Snapshot.model_validate_json(bytes(raw))
    except ValidationError as exc:
        problems = "; ".join(
            # A check of the whole file (``Snapshot``) has no place to name
            ": ".join(
                part
                for part in (
                    shown(".".join(str(part) for part in error["loc"])),
                    error["type"]
                    + (f" ({error['msg']})" if error["type"] == "value_error" else ""),
                )
                if part
            )
            for error in exc.errors(include_input=False, include_url=False)[:10]
        )
        raise SnapshotError(f"the snapshot file does not validate: {problems}") from None

"""The fact registry behind the AgentCore rules and the capability catalog.

Every rule and every capability must rest on facts that someone checked
against a primary source on a known date. ``data/facts.json`` records them:
each fact has a stable id, a one-sentence claim, a status, the source URL, a
short quotation or the exact field that supports it, the date it was checked
and what in the design depends on it.

A fact has one of four statuses:

- ``verified``: confirmed against its source. A rule or a capability may rest
  on it.
- ``unresolved``: primary sources give different answers and nothing read so
  far settles which is right. The fact lists every answer under
  ``alternatives`` with the evidence for each, so whatever depends on the
  question has to hold for all of them.
- ``superseded``: confirmed when it was published, and no longer true since
  ``superseded_on``. It is kept as history; nothing may rest on it as the
  present state.
- ``dropped``: could not be confirmed, or turned out to be false. It is kept
  with the reason, so nothing can be built on it by accident.

``threatcode.agentcore.validators.check_citations`` rejects a rule or a
capability that cites an unknown, dropped or superseded fact, or an unresolved
one without saying that it holds for every answer.

A fact may carry ``checks``: machine-readable statements about the vendored
snapshots (an enum, a property path, an IAM action) that
``validators.check_fact_evidence`` re-tests whenever the snapshots change.
``CHECK_KINDS`` names every kind of check and the arguments it takes; a check
of another kind, or one with a missing, misspelt or mistyped argument, is
refused when the registry is read, so no check can pass by testing nothing.

Loading the registry never looks at the clock. That a date lies in the future
is something ``validators.check_fact_dates`` reports, which the test suite
runs, so a scan cannot fail because the machine it runs on has a wrong date.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import date
from enum import Enum
from functools import lru_cache
from types import MappingProxyType
from typing import Any, TypeVar

from threatcode.agentcore._data import AgentCoreDataError, parse_json_object, read_bytes

FACTS_PATH = "facts.json"
FACTS_FORMAT = 2
MAX_EVIDENCE_WORDS = 25

_ID_RE = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+)*")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_HOST_RE = re.compile(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})+")
_SOURCE_RE = re.compile(r"https://(?P<host>[a-z0-9.-]+)(?:[/?#].*)?")
_FIELDS = frozenset(
    {
        "id",
        "claim",
        "status",
        "source",
        "evidence",
        "checked",
        "published",
        "access",
        "used_by",
        "reason",
        "note",
        "superseded_on",
        "references",
        "alternatives",
        "checks",
    }
)
_REFERENCE_FIELDS = frozenset({"source", "evidence", "checked", "published", "access"})
_ALTERNATIVE_FIELDS = frozenset({"answer", "references"})


class FactRegistryError(AgentCoreDataError):
    """The fact registry is malformed."""


class UnknownFactError(FactRegistryError):
    """No fact has the requested id."""


class FactStatus(str, Enum):
    VERIFIED = "verified"
    """Confirmed against its source on the day in ``checked``."""
    UNRESOLVED = "unresolved"
    """Sources disagree; ``alternatives`` lists every answer with its evidence."""
    SUPERSEDED = "superseded"
    """Confirmed once, and no longer true since ``superseded_on``."""
    DROPPED = "dropped"
    """Could not be confirmed, or is false; ``reason`` says which."""


# ---------------------------------------------------------------------------
# The checks a fact may carry
# ---------------------------------------------------------------------------


def _is_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_text_list(value: object) -> bool:
    return isinstance(value, (list, tuple)) and all(_is_text(item) for item in value)


def _is_filled_text_list(value: object) -> bool:
    return _is_text_list(value) and bool(value)


def _is_filled_scalar_list(value: object) -> bool:
    return (
        isinstance(value, (list, tuple))
        and bool(value)
        and all(isinstance(item, (str, int, float)) for item in value)
    )


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_flag(value: object) -> bool:
    return isinstance(value, bool)


def _is_flag_or_null(value: object) -> bool:
    return value is None or isinstance(value, bool)


@dataclass(frozen=True)
class CheckArgument:
    """One argument of a kind of check."""

    name: str
    form: str
    """What the value must be, in words, for the error message."""
    accepts: Callable[[object], bool]
    required: bool = True


def _text(name: str) -> CheckArgument:
    return CheckArgument(name, "text", _is_text)


_TYPE = _text("type")
_PATH = _text("path")
_ACTION = CheckArgument("action", "an IAM action such as iam:PassRole", _is_text)

CHECK_KINDS: Mapping[str, tuple[CheckArgument, ...]] = MappingProxyType(
    {
        # The schema allows exactly these values at the path
        "cfn-enum": (
            _TYPE,
            _PATH,
            CheckArgument("values", "a list of at least one value", _is_filled_scalar_list),
        ),
        # The schema has, or does not have, the property path
        "cfn-property": (_TYPE, _PATH),
        "cfn-no-property": (_TYPE, _PATH),
        # The top-level property is, or is not, in the schema's required list
        "cfn-required": (
            _TYPE,
            _text("property"),
            CheckArgument("required", "true or false", _is_flag),
        ),
        # Ref returns these properties; sources_agree is what the loader derives from the
        # reference page: true, false, or null when the page shows nothing to compare
        "cfn-ref": (
            _TYPE,
            CheckArgument("properties", "a list of at least one property", _is_filled_text_list),
            CheckArgument("sources_agree", "true, false or null", _is_flag_or_null),
        ),
        # Fn::GetAtt offers at least these attributes
        "cfn-getatt": (
            _TYPE,
            CheckArgument("attributes", "a list of at least one attribute", _is_filled_text_list),
        ),
        "cfn-type-count": (_text("prefix"), CheckArgument("count", "a whole number", _is_count)),
        "cfn-types": (
            CheckArgument("types", "a list of at least one resource type", _is_filled_text_list),
        ),
        # The action exists; with resources, it applies to exactly these resource types
        # (an empty list: to none, so only "*" scopes it); with annotations, AWS marks it
        # with at least these properties, for example IsDataPlane
        "iam-action": (
            _ACTION,
            CheckArgument("resources", "a list of resource type names", _is_text_list, False),
            CheckArgument(
                "annotations", "a list of at least one annotation", _is_filled_text_list, False
            ),
        ),
        "iam-no-action": (_ACTION,),
        "iam-resource": (_text("service"), _text("name"), _text("arn")),
        # The API operation is authorized by exactly these actions; with passed_to_service,
        # its iam:PassRole entry names that service principal; with further, the fact is
        # about when those of the actions are needed (capabilities.FURTHER_ACTIONS)
        "iam-operation": (
            _text("service"),
            _text("operation"),
            CheckArgument("actions", "a list of at least one IAM action", _is_filled_text_list),
            CheckArgument("passed_to_service", "a service principal", _is_text, False),
            CheckArgument(
                "further", "a list of at least one of the actions", _is_filled_text_list, False
            ),
        ),
        "managed-policy": (
            _text("name"),
            CheckArgument("has_deny", "true or false", _is_flag, False),
        ),
    }
)
"""Every kind of check, with the arguments it takes."""


def check_shape_problem(kind: str, arguments: Mapping[str, object]) -> str | None:
    """What is wrong with the kind or the arguments of a check; None when it is well formed."""
    expected = CHECK_KINDS.get(kind)
    if expected is None:
        return f"unknown check kind {kind!r}; the kinds are {', '.join(sorted(CHECK_KINDS))}"
    names = [argument.name for argument in expected]
    unknown = sorted(set(arguments) - set(names))
    if unknown:
        return (
            f"a {kind} check takes {', '.join(names)}; it has no argument "
            f"{', '.join(repr(name) for name in unknown)}"
        )
    for argument in expected:
        if argument.name not in arguments:
            if argument.required:
                return f"a {kind} check needs the argument {argument.name!r}"
        elif not argument.accepts(arguments[argument.name]):
            return f"in a {kind} check, {argument.name!r} must be {argument.form}"
    return None


@dataclass(frozen=True)
class FactCheck:
    """One machine-readable statement about the vendored snapshots."""

    kind: str
    arguments: tuple[tuple[str, Any], ...]

    def get(self, name: str) -> Any:
        return dict(self.arguments).get(name)

    def has(self, name: str) -> bool:
        return any(key == name for key, _ in self.arguments)

    def shape_problem(self) -> str | None:
        """What is wrong with the kind or the arguments; None when the check is well formed."""
        return check_shape_problem(self.kind, dict(self.arguments))


# ---------------------------------------------------------------------------
# Facts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Reference:
    """A source, what in it supports the fact, and the day it was read."""

    source: str
    """An https URL."""
    evidence: str
    """A quotation of at most 25 words, or the exact field, table or section."""
    checked: str
    """The day the source was read, as ``YYYY-MM-DD``."""
    published: str | None = None
    """The day the source was published, when it carries a date."""
    access: str | None = None
    """How the source was read, when not by an automated fetch of its URL."""

    @property
    def host(self) -> str:
        return source_host(self.source)


@dataclass(frozen=True)
class Alternative:
    """One of the answers an unresolved fact is torn between."""

    answer: str
    references: tuple[Reference, ...]


@dataclass(frozen=True)
class Fact:
    id: str
    claim: str
    status: FactStatus
    used_by: tuple[str, ...]
    """What in the design depends on the fact."""
    source: str | None = None
    """URL of the primary source."""
    evidence: str | None = None
    """A quotation of at most 25 words, or the exact field that supports the claim."""
    checked: str | None = None
    """The day the source was read, as ``YYYY-MM-DD``."""
    published: str | None = None
    """The day the source was published, as ``YYYY-MM-DD``."""
    access: str | None = None
    """How the source was read, when not by an automated fetch of its URL."""
    reason: str | None = None
    """Dropped: why it could not be confirmed. Unresolved: what would settle it.
    Superseded: what changed."""
    note: str | None = None
    superseded_on: str | None = None
    """For a superseded fact: the day it stopped being true."""
    checks: tuple[FactCheck, ...] = ()
    references: tuple[Reference, ...] = ()
    """Further sources: a second source for a verified fact, the source of the change for
    a superseded one."""
    alternatives: tuple[Alternative, ...] = ()
    """For an unresolved fact: every answer, with the sources that give it."""

    @property
    def verified(self) -> bool:
        return self.status is FactStatus.VERIFIED

    @property
    def primary(self) -> Reference | None:
        """The primary source as a ``Reference``; None for a fact that names none."""
        if self.source is None or self.evidence is None or self.checked is None:
            return None
        return Reference(self.source, self.evidence, self.checked, self.published, self.access)

    @property
    def all_references(self) -> tuple[Reference, ...]:
        """Every source the fact names: the primary one, further ones and those of each answer."""
        primary = self.primary
        found = [primary] if primary is not None else []
        found.extend(self.references)
        for alternative in self.alternatives:
            found.extend(alternative.references)
        return tuple(found)

    @property
    def dates(self) -> tuple[tuple[str, str], ...]:
        """Every date the fact states, with what it dates, for example ``("checked", ...)``."""
        found: list[tuple[str, str]] = []
        if self.superseded_on is not None:
            found.append(("superseded_on", self.superseded_on))
        for reference in self.all_references:
            found.append((f"checked ({reference.host})", reference.checked))
            if reference.published is not None:
                found.append((f"published ({reference.host})", reference.published))
        return tuple(found)


@dataclass(frozen=True)
class RegistrySummary:
    """The registry in numbers, computed from the registry itself."""

    facts: int
    verified: int
    unresolved: int
    superseded: int
    dropped: int
    checks: int
    """Machine checks, over all facts."""
    facts_with_checks: int
    hosts: tuple[str, ...]
    """The hosts of every source, sorted."""

    def describe(self) -> str:
        return (
            f"{self.facts} facts ({self.verified} verified, {self.unresolved} unresolved, "
            f"{self.superseded} superseded, {self.dropped} dropped), {self.checks} machine "
            f"checks on {self.facts_with_checks} facts, sources on {len(self.hosts)} hosts"
        )


@dataclass(frozen=True)
class FactRegistry:
    facts: tuple[Fact, ...]
    _by_id: Mapping[str, Fact] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_by_id", {f.id: f for f in self.facts})

    def __iter__(self) -> Iterator[Fact]:
        return iter(self.facts)

    def __len__(self) -> int:
        return len(self.facts)

    def get(self, fact_id: str) -> Fact | None:
        return self._by_id.get(fact_id)

    def is_verified(self, fact_id: str) -> bool:
        """True only for a known fact with the status ``verified``."""
        found = self.get(fact_id)
        return found is not None and found.verified

    def with_status(self, status: FactStatus) -> tuple[Fact, ...]:
        return tuple(f for f in self.facts if f.status is status)

    @property
    def verified(self) -> tuple[Fact, ...]:
        return self.with_status(FactStatus.VERIFIED)

    @property
    def unresolved(self) -> tuple[Fact, ...]:
        return self.with_status(FactStatus.UNRESOLVED)

    @property
    def superseded(self) -> tuple[Fact, ...]:
        return self.with_status(FactStatus.SUPERSEDED)

    @property
    def dropped(self) -> tuple[Fact, ...]:
        return self.with_status(FactStatus.DROPPED)

    @property
    def check_count(self) -> int:
        """How many machine checks the facts carry between them."""
        return sum(len(f.checks) for f in self.facts)

    def source_hosts(self) -> tuple[str, ...]:
        """The host of every source any fact names, sorted and without repeats."""
        return tuple(sorted({ref.host for f in self.facts for ref in f.all_references}))

    def summary(self) -> RegistrySummary:
        return RegistrySummary(
            facts=len(self.facts),
            verified=len(self.verified),
            unresolved=len(self.unresolved),
            superseded=len(self.superseded),
            dropped=len(self.dropped),
            checks=self.check_count,
            facts_with_checks=sum(1 for f in self.facts if f.checks),
            hosts=self.source_hosts(),
        )


def source_host(url: str) -> str:
    """The host of a source URL.

    Raises ``ValueError`` unless the URL is ``https://`` followed by a lower-case host
    name with a dot in it and then nothing, a path, a query or a fragment. That leaves
    no room for credentials, a port, an address in brackets or whitespace.
    """
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ValueError("a source must be an https URL")
    if not url.isprintable() or any(character.isspace() for character in url):
        raise ValueError("a source URL holds no whitespace or control characters")
    found = _SOURCE_RE.fullmatch(url)
    if found is None or not _HOST_RE.fullmatch(found.group("host")):
        raise ValueError(
            "after https:// a source URL needs a host name such as docs.aws.amazon.com, "
            "without credentials or a port"
        )
    return found.group("host")


def _text_field(raw: Mapping[str, Any], key: str, where: str, *, required: bool) -> str | None:
    value = raw.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        raise FactRegistryError(f"{where}: {key} must be non-empty text")
    return value.strip()


def _date_field(raw: Mapping[str, Any], key: str, where: str, *, required: bool) -> str | None:
    value = _text_field(raw, key, where, required=required)
    if value is None:
        return None
    if not _DATE_RE.fullmatch(value):
        raise FactRegistryError(f"{where}: {key} must be a date like 2026-01-31")
    try:
        date.fromisoformat(value)
    except ValueError:
        raise FactRegistryError(f"{where}: {key} is not a day of the calendar: {value}") from None
    return value


def _source_field(raw: Mapping[str, Any], where: str, *, required: bool) -> str | None:
    value = _text_field(raw, "source", where, required=required)
    if value is None:
        return None
    try:
        source_host(value)
    except ValueError as exc:
        raise FactRegistryError(f"{where}: the source must be an https URL: {exc}") from None
    return value


def _evidence_field(raw: Mapping[str, Any], where: str, *, required: bool) -> str | None:
    value = _text_field(raw, "evidence", where, required=required)
    if value is not None and len(value.split()) > MAX_EVIDENCE_WORDS:
        raise FactRegistryError(
            f"{where}: the evidence is longer than {MAX_EVIDENCE_WORDS} words; "
            "quote less or name the field"
        )
    return value


def _published_field(raw: Mapping[str, Any], where: str, checked: str | None) -> str | None:
    published = _date_field(raw, "published", where, required=False)
    if published is not None and checked is not None and published > checked:
        raise FactRegistryError(
            f"{where}: published on {published}, after it was checked on {checked}"
        )
    return published


_Field = TypeVar("_Field")


def _present(value: _Field | None, where: str, name: str) -> _Field:
    """A field read with ``required=True``, which is never None; this says so to the type
    checker, and refuses the entry should that ever change."""
    if value is None:
        raise FactRegistryError(f"{where}: {name} is required")
    return value


def _parse_reference(raw: Any, where: str) -> Reference:
    if not isinstance(raw, dict):
        raise FactRegistryError(f"{where}: a reference must be an object")
    unexpected = sorted(set(raw) - _REFERENCE_FIELDS)
    if unexpected:
        raise FactRegistryError(f"{where}: unexpected fields {', '.join(unexpected)}")
    source = _present(_source_field(raw, where, required=True), where, "source")
    evidence = _present(_evidence_field(raw, where, required=True), where, "evidence")
    checked = _present(_date_field(raw, "checked", where, required=True), where, "checked")
    return Reference(
        source=source,
        evidence=evidence,
        checked=checked,
        published=_published_field(raw, where, checked),
        access=_text_field(raw, "access", where, required=False),
    )


def _parse_references(raw: Any, where: str) -> tuple[Reference, ...]:
    if not isinstance(raw, list):
        raise FactRegistryError(f"{where}: references must be a list")
    return tuple(_parse_reference(entry, f"{where}, reference {n}") for n, entry in enumerate(raw))


def _parse_alternative(raw: Any, where: str) -> Alternative:
    if not isinstance(raw, dict):
        raise FactRegistryError(f"{where}: an alternative must be an object")
    unexpected = sorted(set(raw) - _ALTERNATIVE_FIELDS)
    if unexpected:
        raise FactRegistryError(f"{where}: unexpected fields {', '.join(unexpected)}")
    answer = _present(_text_field(raw, "answer", where, required=True), where, "answer")
    references = _parse_references(raw.get("references"), where)
    if not references:
        raise FactRegistryError(f"{where}: an alternative needs at least one reference")
    return Alternative(answer=answer, references=references)


def _parse_check(raw: Any, fact_id: str) -> FactCheck:
    if not isinstance(raw, dict) or not isinstance(raw.get("kind"), str):
        raise FactRegistryError(f"fact {fact_id}: a check must be an object with a kind")
    kind: str = raw["kind"]
    arguments = {str(key): value for key, value in raw.items() if key != "kind"}
    problem = check_shape_problem(kind, arguments)
    if problem is not None:
        raise FactRegistryError(f"fact {fact_id}: {problem}")
    frozen = tuple(sorted((key, _freeze(value)) for key, value in arguments.items()))
    return FactCheck(kind=kind, arguments=frozen)


def _freeze(value: Any) -> Any:
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, dict):
        return tuple(sorted((str(k), _freeze(v)) for k, v in value.items()))
    return value


def _refuse(raw: Mapping[str, Any], keys: tuple[str, ...], fact_id: str, why: str) -> None:
    present = [key for key in keys if key in raw]
    if present:
        raise FactRegistryError(f"fact {fact_id}: {why}, so it has no {', '.join(present)}")


def _refuse_by_status(raw: dict[str, Any], status: FactStatus, fact_id: str) -> None:
    """Refuse the fields a fact of this status does not have."""
    if status is FactStatus.UNRESOLVED:
        _refuse(
            raw,
            ("source", "evidence", "checked", "published", "access"),
            fact_id,
            "an unresolved fact keeps its sources under alternatives",
        )
    else:
        _refuse(raw, ("alternatives",), fact_id, "only an unresolved fact lists answers")
    if status is FactStatus.VERIFIED:
        _refuse(raw, ("reason",), fact_id, "a verified fact needs no reason (use note)")
    if status is not FactStatus.SUPERSEDED:
        _refuse(raw, ("superseded_on",), fact_id, f"the fact is {status.value}")


def _parse_alternatives(raw: dict[str, Any], where: str) -> tuple[Alternative, ...]:
    """The answers an unresolved fact lists: at least two, each a different one."""
    listed = raw.get("alternatives")
    if not isinstance(listed, list) or len(listed) < 2:
        raise FactRegistryError(f"{where}: an unresolved fact lists at least two alternatives")
    alternatives = tuple(
        _parse_alternative(entry, f"{where}, alternative {n}") for n, entry in enumerate(listed)
    )
    if len({alternative.answer for alternative in alternatives}) != len(alternatives):
        raise FactRegistryError(f"{where}: two alternatives give the same answer")
    return alternatives


def _parse_fact(raw: Any) -> Fact:
    if not isinstance(raw, dict):
        raise FactRegistryError("every fact must be an object")
    fact_id = raw.get("id")
    if not isinstance(fact_id, str) or not _ID_RE.fullmatch(fact_id):
        raise FactRegistryError(
            f"not a fact id (lower case words joined by dots or hyphens): {fact_id!r}"
        )
    where = f"fact {fact_id}"
    unexpected = sorted(set(raw) - _FIELDS)
    if unexpected:
        raise FactRegistryError(f"{where}: unexpected fields {', '.join(unexpected)}")
    try:
        status = FactStatus(raw.get("status"))
    except ValueError:
        statuses = ", ".join(repr(member.value) for member in FactStatus)
        raise FactRegistryError(
            f"{where}: status must be one of {statuses}, got {raw.get('status')!r}"
        ) from None
    used_by = raw.get("used_by")
    if (
        not isinstance(used_by, list)
        or not used_by
        or not all(isinstance(item, str) and item.strip() for item in used_by)
    ):
        raise FactRegistryError(f"{where}: used_by must list what depends on the fact")

    _refuse_by_status(raw, status, fact_id)

    sourced = status in (FactStatus.VERIFIED, FactStatus.SUPERSEDED)
    source = _source_field(raw, where, required=sourced)
    evidence = _evidence_field(raw, where, required=sourced)
    checked = _date_field(raw, "checked", where, required=sourced)
    if source is None and (evidence is not None or checked is not None):
        raise FactRegistryError(f"{where}: evidence and checked need a source")
    if source is not None and (evidence is None or checked is None):
        raise FactRegistryError(f"{where}: a source needs its evidence and the day it was checked")
    published = _published_field(raw, where, checked)
    access = _text_field(raw, "access", where, required=False)
    if source is None and (published is not None or access is not None):
        raise FactRegistryError(f"{where}: published and access describe a source; there is none")

    references = _parse_references(raw.get("references", []), where)
    alternatives = _parse_alternatives(raw, where) if status is FactStatus.UNRESOLVED else ()
    if status is FactStatus.SUPERSEDED and not references:
        raise FactRegistryError(
            f"{where}: a superseded fact names, under references, the source of the change"
        )

    checks = raw.get("checks", [])
    if not isinstance(checks, list):
        raise FactRegistryError(f"{where}: checks must be a list")
    if checks and status not in (FactStatus.VERIFIED, FactStatus.UNRESOLVED):
        raise FactRegistryError(f"{where}: a {status.value} fact cannot carry checks")
    claim = _present(_text_field(raw, "claim", where, required=True), where, "claim")
    return Fact(
        id=fact_id,
        claim=claim,
        status=status,
        used_by=tuple(item.strip() for item in used_by),
        source=source,
        evidence=evidence,
        checked=checked,
        published=published,
        access=access,
        reason=_text_field(raw, "reason", where, required=status is not FactStatus.VERIFIED),
        note=_text_field(raw, "note", where, required=False),
        superseded_on=_date_field(
            raw, "superseded_on", where, required=status is FactStatus.SUPERSEDED
        ),
        checks=tuple(_parse_check(check, fact_id) for check in checks),
        references=references,
        alternatives=alternatives,
    )


def parse_facts(raw: bytes, name: str = FACTS_PATH) -> FactRegistry:
    """Parse and validate a fact registry; ``name`` is used in error messages."""
    data = parse_json_object(raw, name)
    if data.get("format") != FACTS_FORMAT:
        raise FactRegistryError(f"{name}: format {data.get('format')!r}, expected {FACTS_FORMAT}")
    entries = data.get("facts")
    if not isinstance(entries, list) or not entries:
        raise FactRegistryError(f"{name}: needs a non-empty facts list")
    facts = tuple(_parse_fact(entry) for entry in entries)
    seen: set[str] = set()
    for item in facts:
        if item.id in seen:
            raise FactRegistryError(f"{name}: the fact id {item.id} is used twice")
        seen.add(item.id)
    return FactRegistry(facts)


@lru_cache(maxsize=1)
def load_facts() -> FactRegistry:
    """The fact registry that ships with ThreatCode."""
    return parse_facts(read_bytes(FACTS_PATH))


def fact(fact_id: str) -> Fact:
    """The fact with this id; raises ``UnknownFactError`` when there is none."""
    found = load_facts().get(fact_id)
    if found is None:
        raise UnknownFactError(f"no fact has the id {fact_id!r}")
    return found


def is_verified(fact_id: str) -> bool:
    """Whether the shipped registry holds this id with the status ``verified``."""
    return load_facts().is_verified(fact_id)

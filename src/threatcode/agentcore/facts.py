"""The fact registry behind the AgentCore rules and the capability catalog.

Every rule and every capability must rest on facts that someone checked
against a primary source on a known date. ``data/facts.json`` records them:
each fact has a stable id, a one-sentence claim, a status, the source URL, a
short quotation or the exact field that supports it, the date it was checked
and what in the design depends on it. A fact that could not be confirmed is
kept with the status ``dropped`` and the reason, so nothing can be built on it
by accident: ``threatcode.agentcore.validators.check_citations`` rejects a rule
or a capability that cites a dropped or unknown fact.

A fact may carry ``checks``: machine-readable statements about the vendored
snapshots (an enum, a property path, an IAM action) that
``validators.check_fact_evidence`` re-tests whenever the snapshots change.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from typing import Any

from threatcode.agentcore._data import AgentCoreDataError, parse_json_object, read_bytes

FACTS_PATH = "facts.json"
FACTS_FORMAT = 1
MAX_EVIDENCE_WORDS = 25

_ID_RE = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+)*")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_FIELDS = frozenset(
    {
        "id",
        "claim",
        "status",
        "source",
        "evidence",
        "checked",
        "used_by",
        "reason",
        "note",
        "checks",
    }
)


class FactRegistryError(AgentCoreDataError):
    """The fact registry is malformed."""


class UnknownFactError(FactRegistryError):
    """No fact has the requested id."""


class FactStatus(str, Enum):
    VERIFIED = "verified"
    DROPPED = "dropped"


@dataclass(frozen=True)
class FactCheck:
    """One machine-readable statement about the vendored snapshots."""

    kind: str
    arguments: tuple[tuple[str, Any], ...]

    def get(self, name: str) -> Any:
        return dict(self.arguments).get(name)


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
    reason: str | None = None
    """For a dropped fact: why it could not be confirmed and what was tried."""
    note: str | None = None
    checks: tuple[FactCheck, ...] = ()

    @property
    def verified(self) -> bool:
        return self.status is FactStatus.VERIFIED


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

    @property
    def verified(self) -> tuple[Fact, ...]:
        return tuple(f for f in self.facts if f.verified)

    @property
    def dropped(self) -> tuple[Fact, ...]:
        return tuple(f for f in self.facts if not f.verified)


def _text(raw: Mapping[str, Any], key: str, fact_id: str, *, required: bool) -> str | None:
    value = raw.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        raise FactRegistryError(f"fact {fact_id}: {key} must be non-empty text")
    return value.strip()


def _parse_check(raw: Any, fact_id: str) -> FactCheck:
    if not isinstance(raw, dict) or not isinstance(raw.get("kind"), str):
        raise FactRegistryError(f"fact {fact_id}: a check must be an object with a kind")
    arguments = tuple(sorted((str(k), _freeze(v)) for k, v in raw.items() if k != "kind"))
    return FactCheck(kind=raw["kind"], arguments=arguments)


def _freeze(value: Any) -> Any:
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, dict):
        return tuple(sorted((str(k), _freeze(v)) for k, v in value.items()))
    return value


def _parse_fact(raw: Any) -> Fact:
    if not isinstance(raw, dict):
        raise FactRegistryError("every fact must be an object")
    fact_id = raw.get("id")
    if not isinstance(fact_id, str) or not _ID_RE.fullmatch(fact_id):
        raise FactRegistryError(
            f"not a fact id (lower case words joined by dots or hyphens): {fact_id!r}"
        )
    unexpected = sorted(set(raw) - _FIELDS)
    if unexpected:
        raise FactRegistryError(f"fact {fact_id}: unexpected fields {', '.join(unexpected)}")
    try:
        status = FactStatus(raw.get("status"))
    except ValueError:
        raise FactRegistryError(
            f"fact {fact_id}: status must be 'verified' or 'dropped', got {raw.get('status')!r}"
        ) from None
    used_by = raw.get("used_by")
    if (
        not isinstance(used_by, list)
        or not used_by
        or not all(isinstance(item, str) and item.strip() for item in used_by)
    ):
        raise FactRegistryError(f"fact {fact_id}: used_by must list what depends on the fact")
    verified = status is FactStatus.VERIFIED
    source = _text(raw, "source", fact_id, required=verified)
    evidence = _text(raw, "evidence", fact_id, required=verified)
    checked = _text(raw, "checked", fact_id, required=verified)
    reason = _text(raw, "reason", fact_id, required=not verified)
    if source is not None and not source.startswith("https://"):
        raise FactRegistryError(f"fact {fact_id}: the source must be an https URL")
    if checked is not None and not _DATE_RE.fullmatch(checked):
        raise FactRegistryError(f"fact {fact_id}: checked must be a date like 2026-01-31")
    if evidence is not None and len(evidence.split()) > MAX_EVIDENCE_WORDS:
        raise FactRegistryError(
            f"fact {fact_id}: the evidence is longer than {MAX_EVIDENCE_WORDS} words; "
            "quote less or name the field"
        )
    checks = raw.get("checks", [])
    if not isinstance(checks, list):
        raise FactRegistryError(f"fact {fact_id}: checks must be a list")
    if checks and not verified:
        raise FactRegistryError(f"fact {fact_id}: a dropped fact cannot carry checks")
    claim = _text(raw, "claim", fact_id, required=True)
    assert claim is not None
    return Fact(
        id=fact_id,
        claim=claim,
        status=status,
        used_by=tuple(item.strip() for item in used_by),
        source=source,
        evidence=evidence,
        checked=checked,
        reason=reason,
        note=_text(raw, "note", fact_id, required=False),
        checks=tuple(_parse_check(check, fact_id) for check in checks),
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

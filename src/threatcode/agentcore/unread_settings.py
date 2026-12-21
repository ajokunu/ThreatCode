"""What a snapshot of a deployed account does not hold that builtin rules read.

The collector reads only the settings the analysis needs and that hold no secret
(``threatcode.agentcore.collector.convert``): it never reads some settings of a kind
(``convert.NOT_READ``: encryption, versioning, logging and the like), and it withholds the
values of an agent's environment except where one names a resource it collected
(``convert.WITHHELD_BY_DESIGN``). A rule on such a setting decides nothing on a snapshot,
because the snapshot's evidence is ``deployed``: 1.0.0's matcher reads a property it does
not hold as unknown (``values.missing_is_unknown``), unless it is a key missing from a block
the snapshot holds in full, which is absent as a fact (``values.held_in_full_settles``); an
attribute the collector never reads is in no such block. And 1.0.0's enrichment leaves a fact
unknown where it rests on such a setting or on a companion resource a snapshot never holds
(``ir.enrich.unknown_facts``). This module says so, once per kind, so that "no
finding" on a snapshot is never read as "the setting is safe":

- ``settings_not_collected`` derives, from the builtin rules and the converter, the
  settings of each kind that a rule reads and a snapshot does not hold in full, with the
  rules on them (``UnreadSettings``);
- ``settings_gaps`` lists one entry for each such kind an input collected from a deployed
  account holds, of the reason ``SETTINGS_NOT_COLLECTED``. It is of the class of what lies
  outside the input: no scan of a snapshot can close it, and it never makes the scan
  incomplete.

Ported from the access phase of the branch before the port onto 1.0.0's rules and matcher:
a rule applies to a type by its exact ``resource_types`` (``Rule.matches_type``), and a
condition is read by 1.0.0's three-valued logic (``can_hold_without``).
"""

from __future__ import annotations

import functools
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Final

from threatcode.agentcore import tc_facts
from threatcode.agentcore.collector import convert
from threatcode.agentcore.normalize import TC_KEY
from threatcode.engine.rules.loader import load_builtin_rules
from threatcode.engine.rules.matcher import (
    ELEMENT_PREDICATES,
    LOGICAL_OPERATORS,
    MAX_CONDITION_DEPTH,
    PROPERTY_OPERATORS,
)
from threatcode.ir.enrich import DERIVED, unknown_facts
from threatcode.models.report import NotEvaluable, NotEvaluableKind, NotEvaluableReason
from threatcode.parsers.agentcore_snapshot import FORMAT_TYPE as SNAPSHOT_FORMAT
from threatcode.values import Unknown

__all__ = [
    "UnreadSettings",
    "can_hold_without",
    "paths_read",
    "settings_gaps",
    "settings_not_collected",
]

# The namespace of the facts 1.0.0's enrichment derives (``ir.enrich.DERIVED``)
_DERIVED_PREFIX: Final = f"{DERIVED}."


def paths_read(condition: object) -> frozenset[str]:
    """The property paths a rule condition reads, dotted as the condition writes them.

    Every key of a mapping that is not a logical operator (``all_of``, ``any_of``,
    ``none_of``, ``not``), under each logical operator at any depth to 1.0.0's limit
    (``matcher.MAX_CONDITION_DEPTH``). It walks a condition as
    ``engine.rules.loader.condition_properties`` does, and keeps the whole path where that
    keeps the property it starts with, so that a derived fact (``_tc.<fact>``) is told
    apart from another. The element predicates (``port_overlaps``) name no path.
    """
    found: set[str] = set()

    def walk(node: object, depth: int) -> None:
        if not isinstance(node, Mapping) or depth > MAX_CONDITION_DEPTH:
            return
        for key, value in node.items():
            if key in LOGICAL_OPERATORS:
                children = [value] if isinstance(value, Mapping) else value
                if isinstance(children, list | tuple):
                    for child in children:
                        walk(child, depth + 1)
            elif isinstance(key, str) and key not in ELEMENT_PREDICATES:
                found.add(key)

    walk(condition, 0)
    return frozenset(found)


class _Can(Enum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


_EVERY: Final = frozenset(_Can)
_ONLY_UNKNOWN: Final = frozenset({_Can.UNKNOWN})


def can_hold_without(condition: Mapping[str, Any], never: Callable[[str], bool]) -> bool:
    """Whether a rule's condition can be true on a node on which every value at a path
    that ``never`` takes is unknown, whatever every other value is.

    Read by 1.0.0's three-valued logic (``engine.rules.matcher``): a check on such a value
    is unknown, every other check may be true, false or unknown, and a rule fires only on
    true. A rule whose condition cannot be true there fires on no snapshot: every way it
    can fire needs one of those values. The answer only ever errs towards true, where one
    check could be true and another false that no value makes both: such a rule is said
    to be evaluated on what was collected.
    """
    return _Can.TRUE in _possible(condition, never, 0)


def _possible(condition: object, never: Callable[[str], bool], depth: int) -> frozenset[_Can]:
    """The values ``condition`` can take (``can_hold_without``), as ``matcher._eval``."""
    if depth > MAX_CONDITION_DEPTH or not isinstance(condition, Mapping) or not condition:
        return _ONLY_UNKNOWN
    logical = [op for op in LOGICAL_OPERATORS if op in condition]
    if logical:
        if len(logical) > 1 or len(condition) > 1:
            return _ONLY_UNKNOWN
        return _logical_possible(logical[0], condition[logical[0]], never, depth)
    return _and(_check_possible(key, check, never) for key, check in condition.items())


def _logical_possible(
    op: str, argument: object, never: Callable[[str], bool], depth: int
) -> frozenset[_Can]:
    if op == "not":
        if not isinstance(argument, Mapping):
            return _ONLY_UNKNOWN
        return _not(_possible(argument, never, depth + 1))
    if not isinstance(argument, list | tuple) or not argument:
        return _ONLY_UNKNOWN
    parts = [_possible(item, never, depth + 1) for item in argument]
    if op == "all_of":
        return _and(parts)
    either = _or(parts)
    return either if op == "any_of" else _not(either)


def _check_possible(key: object, check: object, never: Callable[[str], bool]) -> frozenset[_Can]:
    """One property check: unknown when the value it reads is never collected (a derived
    fact is decided by its own value, never so), unknown for an operator the matcher does
    not know, and else anything."""
    if not isinstance(key, str):
        return _ONLY_UNKNOWN
    if key in ELEMENT_PREDICATES:
        return _EVERY
    if _never_collected(key, never):
        return _ONLY_UNKNOWN
    if isinstance(check, Mapping):
        if not check:
            return _ONLY_UNKNOWN
        return _and(_EVERY if op in PROPERTY_OPERATORS else _ONLY_UNKNOWN for op in check)
    return _EVERY


def _never_collected(path: str, never: Callable[[str], bool]) -> bool:
    return not _is_derived_fact(path) and never(path)


def _is_derived_fact(path: str) -> bool:
    return path == TC_KEY or path.startswith(f"{TC_KEY}.")


def _and(parts: Iterable[frozenset[_Can]]) -> frozenset[_Can]:
    listed = list(parts)
    found: set[_Can] = set()
    if all(_Can.TRUE in part for part in listed):
        found.add(_Can.TRUE)
    if any(_Can.FALSE in part for part in listed):
        found.add(_Can.FALSE)
    if any(_Can.UNKNOWN in part for part in listed):
        found.add(_Can.UNKNOWN)
    return frozenset(found)


def _or(parts: Iterable[frozenset[_Can]]) -> frozenset[_Can]:
    return _not(_and(_not(part) for part in parts))


def _not(part: frozenset[_Can]) -> frozenset[_Can]:
    swap = {_Can.TRUE: _Can.FALSE, _Can.FALSE: _Can.TRUE, _Can.UNKNOWN: _Can.UNKNOWN}
    return frozenset(swap[value] for value in part)


@dataclass(frozen=True)
class UnreadSettings:
    """The settings of one kind that builtin rules read and a snapshot does not hold in
    full, with the rules on them; ``kind`` in words for a reader.

    Two parts, each derived from the conditions of the rules (``can_hold_without``) and
    said only when it holds something:

    - ``attributes`` the collector never reads (``convert.NOT_READ``), which a rule reads
      directly or through a fact of 1.0.0's enrichment that rests on one (``_rests_on``), and
      ``facts`` of that enrichment (``derived.<fact>``) that no snapshot decides and that rest
      on no such attribute, but on a resource of their own (``_never_decided``), with the
      rules on them that cannot fire without them (``not_evaluated``: every way such a rule
      can fire needs one of them) and those that can also fire on what was collected
      (``on_collected``: evaluated on the collected values only);
    - ``withheld``, the attributes that hold an environment map, whose values the
      collector withholds by design but where one equals the name, the id or the ARN of a
      resource of a kind an agent can own that the run collected
      (``convert.WITHHELD_BY_DESIGN``), with the rules that read those values, directly
      or through a derived fact the normalizer works out from them (``on_withheld``).
      Such a rule is evaluated on the values the snapshot holds only: a value it holds
      can make it fire, so it is never said not to be evaluated.
    """

    kind: str
    attributes: tuple[str, ...]
    not_evaluated: tuple[str, ...]
    on_collected: tuple[str, ...] = ()
    withheld: tuple[str, ...] = ()
    on_withheld: tuple[str, ...] = ()
    facts: tuple[str, ...] = ()

    @property
    def rules(self) -> tuple[str, ...]:
        """Every rule that reads one of the settings, each once, in the order of their ids."""
        return tuple(sorted({*self.not_evaluated, *self.on_collected, *self.on_withheld}))

    @property
    def detail(self) -> str:
        """What the entry says: each part, and in each every list of rules, that is not
        empty."""
        parts: list[str] = []
        if self.attributes or self.facts:
            lists: list[str] = []
            if self.not_evaluated:
                lists.append(
                    f"the rules on them were not evaluated: {', '.join(self.not_evaluated)}"
                )
            if self.on_collected:
                lists.append(
                    "the rules on them that can also fire on collected settings were evaluated "
                    f"on the collected values only: {', '.join(self.on_collected)}"
                )
            reasons: list[str] = []
            if self.attributes:
                reasons.append(
                    f"the settings of {self.kind} ({', '.join(self.attributes)}) are not in a "
                    "snapshot, because the collector does not read them"
                )
            if self.facts:
                reasons.append(
                    f"the facts of {self.kind} that ThreatCode derives from resources of "
                    f"their own ({', '.join(self.facts)}) are unknown in a snapshot, because "
                    "the collector does not read those resources"
                )
            parts.append(" and ".join(reasons) + ", so " + "; ".join(lists))
        if self.withheld:
            parts.append(
                f"the values of the environment variables of {self.kind} "
                f"({', '.join(self.withheld)}) are in a snapshot only where one equals the "
                "name, the id or the ARN of a resource of a kind an agent can own, collected in "
                "the same run, because the collector withholds every other value by design, so "
                "the rules on them were evaluated on the collected values only: "
                f"{', '.join(self.on_withheld)}"
            )
        return "; and ".join(parts)


def _facts_of(type_name: str, attributes: frozenset[str]) -> frozenset[str]:
    """The derived facts (``_tc.<name>``) that the normalizer works out, on ``type_name``,
    from one of ``attributes`` (``tc_facts.terraform_readings``)."""
    return frozenset(
        item.key
        for item, _, reading in tc_facts.terraform_readings()
        if reading.type_name == type_name and reading.path.split(".", 1)[0] in attributes
    )


def _stated(type_name: str, unknown: frozenset[str]) -> dict[str, Any]:
    """The properties of a resource of ``type_name`` as a snapshot that collected nothing set
    states them: each attribute in ``unknown`` unknown, every other null."""
    return {
        attribute: Unknown() if attribute in unknown else None
        for attribute in convert.ATTRIBUTES.get(type_name, frozenset())
    }


@functools.cache
def _never_decided(type_name: str) -> frozenset[str]:
    """The facts of 1.0.0's enrichment (``derived.<fact>``) that no snapshot decides for
    ``type_name``: those it leaves unknown on a resource of which the snapshot states every
    setting the collector reads as null and every other as unknown
    (``ir.enrich.unknown_facts``)."""
    unread = convert.NOT_READ.get(type_name, frozenset())
    return unknown_facts(type_name, _stated(type_name, unread), evidence="deployed")


@functools.cache
def _rests_on(type_name: str, fact: str) -> frozenset[str]:
    """The attributes the converter does not read that ``fact`` rests on: those whose value,
    unknown alone in a configuration, leaves the fact unknown (``ir.enrich.unknown_facts``)."""
    return frozenset(
        attribute
        for attribute in convert.NOT_READ.get(type_name, frozenset())
        if fact
        in unknown_facts(type_name, _stated(type_name, frozenset({attribute})), evidence="config")
    )


def _top(path: str) -> str:
    return path.split(".", 1)[0]


def _derived(path: str) -> str | None:
    """The fact a ``derived.<fact>...`` path reads, as ``derived.<fact>``; None for any
    other path."""
    if not path.startswith(_DERIVED_PREFIX):
        return None
    return _DERIVED_PREFIX + path[len(_DERIVED_PREFIX) :].split(".", 1)[0]


@functools.cache
def settings_not_collected() -> Mapping[str, UnreadSettings]:
    """By Terraform type the converter writes, the settings that a builtin rule reads and a
    snapshot does not hold in full, with the rules that read them.

    Derived from the rules and the converter, never typed: a type is here exactly when a
    builtin rule that applies to it (``Rule.matches_type``) reads an attribute of it that
    ``convert.NOT_READ`` holds, directly or through a fact of 1.0.0's enrichment that rests on
    it (``_rests_on``), a fact no snapshot decides that rests on no such attribute, the public
    access block of a bucket among them (``_never_decided``), or an attribute of it that
    ``convert.WITHHELD_BY_DESIGN`` holds, directly or through a derived fact worked out from
    it (``_facts_of``). A rule on an attribute never read is not evaluated where its
    condition cannot be true with those attributes unknown, and is evaluated on the collected
    values only where it can (``can_hold_without``). A rule on a withheld environment value
    is evaluated on the collected values only. Its words are ``convert.SETTINGS_WORDS``; a
    type without them is a mistake of the converter, refused here.
    """
    rules = load_builtin_rules()
    found: dict[str, UnreadSettings] = {}
    for type_name in sorted(set(convert.NOT_READ) | set(convert.WITHHELD_BY_DESIGN)):
        unread = convert.NOT_READ.get(type_name, frozenset())
        environment = convert.WITHHELD_BY_DESIGN.get(type_name, frozenset())
        facts = {
            attribute: _facts_of(type_name, frozenset({attribute})) for attribute in environment
        }
        attributes: set[str] = set()
        derived: set[str] = set()
        not_evaluated: set[str] = set()
        on_collected: set[str] = set()
        withheld: set[str] = set()
        on_withheld: set[str] = set()

        undecided = _never_decided(type_name)

        def never(
            path: str, unread: frozenset[str] = unread, undecided: frozenset[str] = undecided
        ) -> bool:
            return _top(path) in unread or _derived(path) in undecided

        for rule in rules:
            if not rule.matches_type(type_name):
                continue
            paths = paths_read(rule.condition)
            read = {_top(path) for path in paths} & unread
            facts_read: set[str] = set()
            for fact in map(_derived, paths):
                if fact in undecided:
                    under = _rests_on(type_name, fact)
                    read |= under
                    if not under:
                        facts_read.add(fact)
            if read or facts_read:
                attributes |= read
                derived |= facts_read
                held = can_hold_without(rule.condition, never)
                (on_collected if held else not_evaluated).add(rule.id)
            values = {_top(path) for path in paths} & environment
            values |= {attribute for attribute in environment if paths & facts[attribute]}
            if values:
                withheld |= values
                on_withheld.add(rule.id)
        if not attributes and not derived and not withheld:
            continue
        words = convert.SETTINGS_WORDS.get(type_name)
        if words is None:
            raise AssertionError(f"{type_name} has settings a rule reads and no words for them")
        found[type_name] = UnreadSettings(
            words,
            tuple(sorted(attributes)),
            tuple(sorted(not_evaluated)),
            tuple(sorted(on_collected)),
            tuple(sorted(withheld)),
            tuple(sorted(on_withheld)),
            tuple(sorted(derived)),
        )
    return MappingProxyType(found)


def settings_gaps(format_type: str, resource_types: Iterable[str]) -> list[NotEvaluable]:
    """In an input read from a snapshot of a deployed account, one entry for each kind it
    holds with settings that builtin rules read and the snapshot does not hold in full
    (``settings_not_collected``), of the kind ``RESOURCE_KIND``.

    ``format_type`` is the input's (``AccessScope.format_type``) and ``resource_types`` the
    types of its resources. Said of no other input: a plan and a template state what they
    set.
    """
    if format_type != SNAPSHOT_FORMAT:
        return []
    held = set(resource_types)
    return [
        NotEvaluable(
            unread.kind,
            NotEvaluableKind.RESOURCE_KIND,
            NotEvaluableReason.SETTINGS_NOT_COLLECTED,
            unread.detail,
        )
        for type_name, unread in settings_not_collected().items()
        if type_name in held
    ]

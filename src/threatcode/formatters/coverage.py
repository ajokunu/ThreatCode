"""What a report did not evaluate, and what it says about its agents, in words.

Every output format must say two things the threats alone do not, whatever severity
filter was applied to them:

- what was not evaluated (``ThreatReport.not_evaluable``), each resource and role by
  name, and whether that leaves the scan incomplete (``ThreatReport.incomplete``). A
  scan that is incomplete never renders as passed or clean.
- for a report with agents, how many there are and how many attack paths the analysis
  found, also when a filter left some of those paths out of the output.

The sentences are written here once, so that the formats and the command line say the
same thing. ``tests/test_cli.py`` walks every output format of ``scan`` and every
severity filter and holds each format to the first point.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableKind,
    ThreatReport,
)
from threatcode.models.threat import ROLE_NOT_EVALUABLE_RULE_ID, ReachCertainty, Threat

# The rule id of the finding the engine raises for a resource that could not be read
# (threatcode.engine.hybrid.NOT_EVALUABLE_RULE_ID). The formatters do not import the
# engine, so it is repeated here; a test holds the two equal.
RESOURCE_NOT_EVALUABLE_RULE_ID = "RESOURCE_NOT_EVALUABLE"

# The rule ids of the info-severity findings that report an entry of not_evaluable: a
# resource that could not be read and a role that was not evaluated in full
GAP_RULE_IDS: frozenset[str] = frozenset(
    {RESOURCE_NOT_EVALUABLE_RULE_ID, ROLE_NOT_EVALUABLE_RULE_ID}
)


def gap_label(entry: NotEvaluable) -> str:
    """One entry as a short phrase, with what it names in the words of ``kind_word``:
    ``Queue (resource, properties unreadable)``, ``S3 buckets (resource kind, settings not
    collected)``."""
    reason = entry.reason.value.replace("_", " ")
    return f"{entry.address} ({kind_word(entry)}, {reason})"


def kind_word(entry: NotEvaluable) -> str:
    """What an entry names, in the words every format uses for the ``kind`` of the JSON
    report: ``resource``, ``role``, and ``resource kind`` for an entry that names a kind of
    resource (``is_kind_entry``), which is no resource."""
    return entry.kind.value.replace("_", " ")


def is_kind_entry(entry: NotEvaluable) -> bool:
    """True for an entry that names a kind of resource, not a resource or a role.

    A snapshot does not hold some settings of some kinds of resource, and a scan says so
    once per kind (kind ``resource_kind``, reason ``settings_not_collected``, the address
    a kind in words, such as ``Lambda functions``). Such an entry is not counted among the
    resources and roles.
    """
    return entry.kind is NotEvaluableKind.RESOURCE_KIND


def counted_entries(report: ThreatReport) -> list[NotEvaluable]:
    """The entries of ``not_evaluable`` that are a resource or a role, not a kind."""
    return [entry for entry in report.not_evaluable if not is_kind_entry(entry)]


def gap_sentence(report: ThreatReport) -> str:
    """The sentences on what was not evaluated; empty when everything was.

    The first counts the resources and the roles, each once however many reasons it has,
    and says whether that leaves the scan incomplete; it is left out when only kinds of
    resource are listed. The second says which kinds of resource have settings that a
    snapshot does not hold; a kind is never counted as a resource. The entries
    themselves are named by each format in its own way.
    """
    entries = counted_entries(report)
    kinds = _kind_sentence(report)
    if not entries:
        return kinds
    counted = _counted({(entry.kind, entry.address) for entry in entries})
    if report.incomplete:
        missing = _counted(
            {(entry.kind, entry.address) for entry in entries if entry.leaves_scan_incomplete}
        )
        text = (
            f"The scan is incomplete: {missing} in the input could not be analyzed, and the "
            "absence of a finding on what was not analyzed says nothing "
            f"({counted} not evaluated in all)."
        )
    else:
        text = (
            f"{counted[0].upper()}{counted[1:]} not evaluated in full: the answer lies outside "
            "the input, so what is reported for them is a lower bound."
        )
    return f"{text} {kinds}" if kinds else text


def _kinds(report: ThreatReport) -> list[str]:
    """The kinds of resource whose settings a snapshot does not hold, each once."""
    return list(
        dict.fromkeys(entry.address for entry in report.not_evaluable if is_kind_entry(entry))
    )


def _kind_sentence(report: ThreatReport) -> str:
    """The sentence on the kinds of resource of which a snapshot does not hold settings.

    Some settings: those the collector never reads, and the values of an environment map
    that it withholds but where one equals the name, the id or the ARN of a resource of a
    kind an agent can own that it collected. A rule on them was not evaluated, or was
    evaluated on the collected values only, and the entry of each kind says which: so the
    sentence says "not in full"."""
    kinds = _kinds(report)
    if not kinds:
        return ""
    count = "one kind" if len(kinds) == 1 else f"{len(kinds)} kinds"
    return (
        f"Some settings of {count} of resource ({', '.join(kinds)}) are not in a snapshot, "
        "so the rules on them were not evaluated in full."
    )


def listed(report: ThreatReport) -> str:
    """How many entries of ``not_evaluable`` there are, as a short phrase: the resources
    and the roles counted each once as ``gap_sentence`` counts them, and the kinds of
    resource apart (``1``, ``2 kinds of resource``, ``1 resource and 1 role, and 1 kind
    of resource``); empty for a report that lists nothing."""
    counted = {(entry.kind, entry.address) for entry in counted_entries(report)}
    kinds = len(_kinds(report))
    if not kinds:
        return str(len(counted)) if counted else ""
    of_kinds = f"{kinds} kind{'' if kinds == 1 else 's'} of resource"
    return f"{_counted(counted)}, and {of_kinds}," if counted else of_kinds


def _counted(entries: set[tuple[NotEvaluableKind, str]]) -> str:
    parts: list[str] = []
    for kind in NotEvaluableKind:
        count = sum(1 for other, _address in entries if other is kind)
        if count:
            parts.append(f"{count} {kind.value}{'' if count == 1 else 's'}")
    return " and ".join(parts)


def gap_reported(entry: NotEvaluable, threats: Iterable[Threat]) -> bool:
    """True when ``threats`` hold the finding that reports ``entry`` itself.

    A severity filter drops those findings; a format that lists findings then lists the
    entry by itself.
    """
    return any(
        threat.rule_id in GAP_RULE_IDS and threat.resource_address == entry.address
        for threat in threats
    )


@dataclass(frozen=True)
class AgentCounts:
    """What the summary line of a scan says about the agents of one or more reports.

    ``attack_paths`` and ``definite`` count the path findings of the reports as the
    engine returned them, before any filter; the line also says how many of them are
    in the output, which a severity filter or an ignore file can make fewer.
    ``roles_not_evaluable`` counts the roles among ``not_evaluable``, each once.
    """

    agents: int
    attack_paths: int
    definite: int
    roles_not_evaluable: int

    @classmethod
    def of(cls, report: ThreatReport) -> AgentCounts | None:
        """The counts of a report as the engine returned it; None when it has no agent."""
        if not report.agent_blast_radius:
            return None
        paths = [threat.path for threat in report.threats if threat.path is not None]
        return cls(
            agents=len(report.agent_blast_radius),
            attack_paths=len(paths),
            definite=sum(1 for path in paths if path.certainty is ReachCertainty.DEFINITE),
            roles_not_evaluable=len(
                {
                    entry.address
                    for entry in report.not_evaluable
                    if entry.kind is NotEvaluableKind.ROLE
                }
            ),
        )

    def plus(self, other: AgentCounts) -> AgentCounts:
        """The counts of two reports, such as two files of a directory scan."""
        return AgentCounts(
            agents=self.agents + other.agents,
            attack_paths=self.attack_paths + other.attack_paths,
            definite=self.definite + other.definite,
            roles_not_evaluable=self.roles_not_evaluable + other.roles_not_evaluable,
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "agents": self.agents,
            "attack_paths": self.attack_paths,
            "definite": self.definite,
            "roles_not_evaluable": self.roles_not_evaluable,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AgentCounts:
        def count(key: str) -> int:
            value = data.get(key, 0)
            return value if isinstance(value, int) and not isinstance(value, bool) else 0

        return cls(
            agents=count("agents"),
            attack_paths=count("attack_paths"),
            definite=count("definite"),
            roles_not_evaluable=count("roles_not_evaluable"),
        )

    def line(self, *, shown: int) -> str:
        """The summary line, for example ``3 agents, 10 attack paths (6 definite), ...``.

        ``shown`` is the number of path findings in the output. When a filter left some
        out, the line says how many, so that it does not contradict a count of findings
        printed beside it.
        """
        agents, paths, roles = self.agents, self.attack_paths, self.roles_not_evaluable
        found = f"{paths} attack path{'' if paths == 1 else 's'}"
        if paths:
            found += f" ({self.definite} definite)"
        text = (
            f"{agents} agent{'' if agents == 1 else 's'}, {found}, "
            f"{roles} role{'' if roles == 1 else 's'} not evaluable"
        )
        left_out = paths - shown
        if left_out > 0:
            text += (
                f"; {left_out} of the attack paths {'is' if left_out == 1 else 'are'} "
                "left out of the output by a filter"
            )
        return text

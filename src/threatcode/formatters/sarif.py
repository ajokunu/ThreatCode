"""SARIF 2.1.0 output formatter for GitHub Code Scanning.

Beside the findings of rules, boundaries and the LLM, a report can hold the findings of
the access analysis (``ThreatSource.PATH``). They differ in three ways:

- Their rule is generic. Many results share one rule id (one per capability), and each
  result names its own agent and target, so the rule entry is written from the rule id
  alone and never from the text of the first result that happens to use it.
- A path finding carries its hops as a code flow: one thread flow whose locations are
  the entry and the destination of each hop, each a logical location (a resource
  address), with the hop's capability, certainty and grants in its properties. The
  input has no file positions for a hop, so no location of a flow is physical, and no
  viewer is promised to draw it.
- Several path findings share a rule and a location: one entry reaches several targets
  with one capability. Each carries a fingerprint of its own (``_path_fingerprint``), so
  a code-scanning service does not merge them into one alert. GitHub's documentation
  ("SARIF support for code scanning") says that code scanning uses
  ``partialFingerprints`` when they exist and "only uses the
  ``primaryLocationLineHash``", so that is the key written.
- What was not evaluated (``ThreatReport.not_evaluable``) is listed as tool execution
  notifications of the invocation, whatever severity filter was applied to the
  results: at level ``error`` when the entry leaves the scan incomplete, ``warning``
  when its answer lies outside the input.

A report without any of this is written exactly as before.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from threatcode.formatters.coverage import is_kind_entry, kind_word
from threatcode.formatters.severity_filter import SeverityFilter, active_filter
from threatcode.models.report import NotEvaluable, ThreatReport
from threatcode.models.threat import (
    PATH_RULE_PREFIX,
    ROLE_NOT_EVALUABLE_RULE_ID,
    UNSCOPED_GRANT_RULE_PREFIX,
    AttackPath,
    PathHop,
    Severity,
    Threat,
    ThreatSource,
)

# The descriptor of the notifications about what was not evaluated
_NOT_EVALUATED_ID = "NOT_EVALUATED"


def _safe_uri(address: str) -> str:
    """Strip non-URI characters from a resource address for use as artifact URI."""
    return re.sub(r"[^A-Za-z0-9_./:@\-]", "", address)


def format_sarif(
    report: ThreatReport, indent: int = 2, *, severity_filter: SeverityFilter | None = None
) -> str:
    """Format threat report as SARIF 2.1.0 JSON.

    When a severity filter left at least one finding out, the run's ``properties`` hold
    ``min_severity`` and ``left_out``; otherwise the run has no ``properties``.
    """
    sarif = _build_sarif(report)
    active = active_filter(severity_filter)
    if active is not None:
        sarif["runs"][0]["properties"] = active.to_dict()
    return json.dumps(sarif, indent=indent, sort_keys=False)


def _build_sarif(report: ThreatReport) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    rule_id_to_index: dict[str, int] = {}

    # The findings of the access analysis by rule: their rule entry speaks for all of them
    of_analysis: dict[str, list[Threat]] = {}
    for threat in report.threats:
        if threat.source is ThreatSource.PATH:
            of_analysis.setdefault(threat.rule_id or threat.id, []).append(threat)

    for threat in report.threats:
        # Add rule definition (deduplicate by rule_id or threat id)
        rule_key = threat.rule_id or threat.id
        if rule_key not in rule_id_to_index:
            rule_id_to_index[rule_key] = len(rules)
            if threat.source is ThreatSource.PATH:
                rules.append(_analysis_rule(rule_key, of_analysis[rule_key]))
            else:
                rules.append(_threat_to_rule(threat, rule_key))

        rule_index = rule_id_to_index[rule_key]
        results.append(_threat_to_result(threat, rule_key, rule_index))

    driver: dict[str, Any] = {
        "name": "ThreatCode",
        "version": report.version,
        "informationUri": "https://github.com/ajokunu/ThreatCode",
        "rules": rules,
    }
    if report.not_evaluable:
        kinds = any(is_kind_entry(entry) for entry in report.not_evaluable)
        driver["notifications"] = [
            _NOT_EVALUATED_WITH_KINDS if kinds else _NOT_EVALUATED_DESCRIPTOR
        ]

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": driver},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            _not_evaluated_notification(entry) for entry in report.not_evaluable
                        ],
                    }
                ],
            }
        ],
    }


def _threat_to_rule(threat: Threat, rule_id: str) -> dict[str, Any]:
    return {
        "id": rule_id,
        "name": _to_pascal_case(threat.title),
        "shortDescription": {"text": threat.title},
        "fullDescription": {"text": threat.description.strip()},
        "help": {
            "text": threat.mitigation.strip() if threat.mitigation else "See description.",
            "markdown": f"**Mitigation**: {threat.mitigation.strip()}" if threat.mitigation else "",
        },
        "defaultConfiguration": {
            "level": _severity_to_sarif_level(threat.severity),
        },
        "properties": {
            "tags": [
                "security",
                f"stride/{threat.stride_category}",
                f"source/{threat.source.value}",
                *[f"mitre/{tid}" for tid in threat.mitre_techniques],
                *_owasp_tags(threat.metadata),
            ],
        },
    }


def _owasp_tags(metadata: dict[str, Any]) -> list[str]:
    """Return SARIF tags for OWASP IDs a rule declares under metadata.owasp."""
    owasp = metadata.get("owasp") if isinstance(metadata, dict) else None
    if not isinstance(owasp, dict):
        return []
    tags: list[str] = []
    for list_name in ("mcp_top_10", "agentic_top_10"):
        ids = owasp.get(list_name)
        if isinstance(ids, list):
            tags.extend(f"owasp-{list_name.replace('_', '-')}/{i}" for i in ids)
    return tags


def _threat_to_result(threat: Threat, rule_id: str, rule_index: int) -> dict[str, Any]:
    text = (
        f"[{threat.stride_category.upper()}] {threat.title}\n\n"
        f"{threat.description.strip()}\n\n"
        f"Resource: {threat.resource_address} ({threat.resource_type})"
    )
    if threat.source is ThreatSource.PATH and threat.mitigation.strip():
        # The rule of such a finding is generic, so what to do about this one is said here
        text += f"\n\nMitigation: {threat.mitigation.strip()}"

    result: dict[str, Any] = {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": _severity_to_sarif_level(threat.severity),
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _safe_uri(threat.resource_address),
                        "uriBaseId": "%SRCROOT%",
                    },
                },
                "logicalLocations": [
                    {
                        "fullyQualifiedName": _safe_uri(threat.resource_address),
                        "kind": "resource",
                    }
                ],
            }
        ],
        "properties": {
            "severity": threat.severity.value,
            "stride_category": threat.stride_category,
            "source": threat.source.value,
            "confidence": threat.confidence,
            "resource_type": threat.resource_type,
        },
    }
    if threat.path is not None:
        result["partialFingerprints"] = _path_fingerprint(rule_id, threat.path)
        result["codeFlows"] = [_code_flow(threat.path)]
        result["properties"].update(
            {
                "entry": threat.path.entry,
                "target": threat.path.target,
                "capability": threat.path.capability,
                "certainty": threat.path.certainty.value,
            }
        )
    return result


# -- Findings of the access analysis -----------------------------------------------------------


def _analysis_rule(rule_id: str, threats: list[Threat]) -> dict[str, Any]:
    """The rule entry of a finding of the access analysis, written from the rule id.

    ``threats`` are the findings of the report with this rule. They decide two things
    that do not depend on which of them comes first: the default level is that of the
    most severe, and the tags are those of all of them.
    """
    title, description, help_text = _analysis_rule_text(rule_id)
    tags: dict[str, None] = {"security": None}
    for threat in threats:
        for tag in (
            f"stride/{threat.stride_category}",
            f"source/{threat.source.value}",
            *[f"mitre/{tid}" for tid in threat.mitre_techniques],
            *_owasp_tags(threat.metadata),
        ):
            tags.setdefault(tag)
    return {
        "id": rule_id,
        "name": _to_pascal_case(re.sub(r"[^A-Za-z0-9 ]", " ", title)),
        "shortDescription": {"text": title},
        "fullDescription": {"text": description},
        "help": {"text": help_text, "markdown": f"**Mitigation**: {help_text}"},
        "defaultConfiguration": {
            "level": _severity_to_sarif_level(max(threat.severity for threat in threats)),
        },
        "properties": {"tags": list(tags)},
    }


def _analysis_rule_text(rule_id: str) -> tuple[str, str, str]:
    """Title, description and help of a rule of the access analysis.

    The rule ids are those of ``threatcode.models.threat.path_rule_id``: a prefix for
    the class of finding and the capability in upper case. The text names the class and
    the capability and nothing of any one result.
    """
    if rule_id.startswith(PATH_RULE_PREFIX):
        capability = _capability_words(rule_id[len(PATH_RULE_PREFIX) :])
        return (
            f"Agent attack path: {capability}",
            "An agent that is taken to be prompt-injected, or a gateway that anyone can "
            f"call, reaches a resource that is not its own and can use it ({capability}). "
            "Each result names the agent, the target and the hops between them, with the "
            "IAM statement that allows each hop.",
            "Scope the grants of the agent's role to the resources of that agent, and give "
            "each agent a role of its own.",
        )
    if rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX):
        capability = _capability_words(rule_id[len(UNSCOPED_GRANT_RULE_PREFIX) :])
        return (
            f"Unscoped grant on an agent role: {capability}",
            f"A role an agent acts with allows a capability ({capability}) on resources "
            "the grant does not name, so the agent reaches every such resource. Each result "
            "names the role, the agents that act with it and the statements.",
            "Name the resources the role needs in place of a wildcard.",
        )
    if rule_id == ROLE_NOT_EVALUABLE_RULE_ID:
        return (
            "Agent role not evaluated in full",
            "A role an agent acts with could not be evaluated in full, so what is reported "
            "for the agent is a lower bound. Each result names the role and what is missing.",
            "Scan an input that holds the policies of the role, or review the role by hand.",
        )
    return (
        "Finding of the agent access analysis",
        "A finding of the analysis of what a prompt-injected agent can reach. Each result "
        "says what was found.",
        "See the result.",
    )


def _capability_words(suffix: str) -> str:
    """The capability part of a rule id as words: ``MEMORY_READ`` gives ``memory read``."""
    return suffix.lower().replace("_", " ")


def _path_fingerprint(rule_id: str, path: AttackPath) -> dict[str, str]:
    """The ``partialFingerprints`` of a path result.

    It is derived from the parts the threat id is derived from
    (``threatcode.models.threat.path_threat_id``): the rule id, the entry, the target and
    the capability. So it is stable across runs, stays the same when the path to the
    target becomes shorter or surer, and differs between two results whenever their ids
    do. The value has the form of GitHub's own line hashes: hexadecimal digits, a colon
    and an occurrence number, which is always 1 because the parts identify the result.
    """
    seed = json.dumps(
        ["fingerprint", rule_id, path.entry, path.target, path.capability],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(seed.encode("ascii")).hexdigest()[:16]
    return {"primaryLocationLineHash": f"{digest}:1"}


def _code_flow(path: AttackPath) -> dict[str, Any]:
    """The hops of a path as a code flow of logical locations, in order."""
    hops = len(path.hops)
    locations: list[dict[str, Any]] = [
        {
            "location": {
                "logicalLocations": [_logical_location(path.entry)],
                "message": {"text": "Entry: taken to be under the control of an attacker"},
            },
            "executionOrder": 0,
        }
    ]
    for order, hop in enumerate(path.hops, start=1):
        locations.append(
            {
                "location": {
                    "logicalLocations": [_logical_location(hop.destination)],
                    "message": {"text": _hop_text(hop)},
                },
                "kinds": [hop.kind.value],
                "executionOrder": order,
                "properties": hop.to_dict(),
            }
        )
    return {
        "message": {
            "text": (
                f"{path.entry} reaches {path.target} in {hops} hop{'' if hops == 1 else 's'} "
                f"({path.capability}, {path.certainty.value})"
            )
        },
        "threadFlows": [{"locations": locations}],
    }


def _hop_text(hop: PathHop) -> str:
    if hop.open_access is not None:
        # The hop needs no credentials, so no action allows it
        rests_on = f"no grant is needed, {hop.open_access.resource} takes requests from anyone"
    else:
        actions = ", ".join(dict.fromkeys(grant.action for grant in hop.evidence))
        rests_on = f"allowed by {actions}"
    return (
        f"{hop.kind.value}: {hop.capability} on {hop.destination} "
        f"({hop.certainty.value}; {rests_on})"
    )


def _logical_location(address: str, kind: str = "resource") -> dict[str, Any]:
    """A node address, or the id of an external target, as a logical location.

    The address is written as it is: it is a name, not a URI, and a target the input
    does not create is named by a scope that holds wildcards. ``kind`` is SARIF's word for
    what the location is: ``resource``, and ``type`` for a kind of resource that an entry
    of what was not evaluated names (``coverage.is_kind_entry``).
    """
    return {"fullyQualifiedName": address, "kind": kind}


# -- What was not evaluated --------------------------------------------------------------------

_NOT_EVALUATED_DESCRIPTOR: dict[str, Any] = {
    "id": _NOT_EVALUATED_ID,
    "name": "NotEvaluated",
    "shortDescription": {"text": "A resource or a role was not evaluated"},
    "fullDescription": {
        "text": (
            "A resource or an IAM role was not evaluated, in whole or in part. The absence "
            "of a result on it says nothing about what it allows."
        )
    },
}
# The same, for a report that lists a kind of resource too (``coverage.is_kind_entry``)
_NOT_EVALUATED_WITH_KINDS: dict[str, Any] = {
    **_NOT_EVALUATED_DESCRIPTOR,
    "shortDescription": {"text": "A resource, a role or a kind of resource was not evaluated"},
    "fullDescription": {
        "text": (
            "A resource, an IAM role or a kind of resource was not evaluated, in whole or in "
            "part. The absence of a result on it says nothing about what it allows."
        )
    },
}


def _not_evaluated_notification(entry: NotEvaluable) -> dict[str, Any]:
    reason = entry.reason.value.replace("_", " ")
    detail = f" ({entry.detail})" if entry.detail else ""
    return {
        "descriptor": {"id": _NOT_EVALUATED_ID, "index": 0},
        # SARIF's "error" says the tool's results are incomplete; an entry whose answer
        # lies outside the input leaves the scan complete and is a warning
        "level": "error" if entry.leaves_scan_incomplete else "warning",
        "message": {
            "text": f"{entry.address} ({kind_word(entry)}) was not evaluated: {reason}{detail}"
        },
        "locations": [
            {
                "logicalLocations": [
                    _logical_location(entry.address, "type" if is_kind_entry(entry) else "resource")
                ]
            }
        ],
        "properties": entry.to_dict(),
    }


_SARIF_LEVELS: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _severity_to_sarif_level(severity: Severity) -> str:
    return _SARIF_LEVELS.get(severity, "warning")


def _to_pascal_case(text: str) -> str:
    return "".join(word.capitalize() for word in re.split(r"[\s_\-]+", text) if word)

"""The grants that only a service can use, as the Markdown and JSON reports show them.

``AgentBlastRadius.set_aside`` lists the Allow statements of an entry's roles that allow
a call only when a named service makes it (``GrantSetAside``). The Markdown report shows
them under the entry, after the reach and before the note on what was not evaluated, one
line each, every name in a code span like the rest of the section. The JSON report has
the key ``set_aside`` on a block exactly when the list is not empty, so every other
report is written as before.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from threatcode.formatters._utils import md_code_span
from threatcode.formatters.json_out import format_json
from threatcode.formatters.markdown import format_markdown
from threatcode.models.report import (
    AgentBlastRadius,
    EntryKind,
    GrantSetAside,
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    Reach,
    ThreatReport,
)
from threatcode.models.threat import ReachCertainty

SERVICE = "bedrock-agentcore.amazonaws.com"
TEXT = "Statement 0 allows its actions only when a service makes the call."
HEADING = "**Not counted.**"
# A pipe, backticks, a mention and a line break that starts a heading
HOSTILE_ROLE = "Ro|le`` @octocat\n# Forged heading"
HOSTILE_POLICY = "Pol|icy` @octocat\n## Forged#Policies.0"
HOSTILE_SID = "S|id`\n### Forged"


def _grant(
    role: str = "Role", policy: str = "Role#Policies.0.PolicyDocument", **more: object
) -> GrantSetAside:
    fields: dict[str, object] = {
        "role": role,
        "policy": policy,
        "statement_index": 0,
        "service": SERVICE,
        "capabilities": ("data.read",),
        "text": TEXT,
    }
    fields.update(more)
    return GrantSetAside(**fields)  # type: ignore[arg-type]


def _report(*grants: GrantSetAside, gap: bool = False) -> ThreatReport:
    gaps = (
        (
            NotEvaluable(
                "Role",
                NotEvaluableKind.ROLE,
                NotEvaluableReason.POLICY_UNREADABLE,
                "a policy could not be read",
            ),
        )
        if gap
        else ()
    )
    radius = AgentBlastRadius(
        agent="Agent",
        kind=EntryKind.RUNTIME,
        roles=("Role",),
        reach=(Reach("memory.read", "Memory", ReachCertainty.DEFINITE, "Role", own=True),),
        not_evaluable=gaps,
        set_aside=grants,
    )
    return ThreatReport(
        version="test", timestamp="2026-01-01T00:00:00+00:00", agent_blast_radius=[radius]
    )


def _section(markdown: str) -> list[str]:
    lines = markdown.splitlines()
    return lines[lines.index("## Agent blast radius") :]


class TestMarkdown:
    def test_each_grant_is_one_line_under_its_heading(self) -> None:
        report = _report(
            _grant(sid="ReadThroughAgentCore"),
            _grant(statement_index=2, capabilities=("data.read", "data.write")),
        )
        lines = _section(format_markdown(report))

        start = next(number for number, line in enumerate(lines) if line.startswith(HEADING))
        assert lines[start + 1] == ""
        assert lines[start + 2 : start + 4] == [
            "- Role `Role`, statement 0 `ReadThroughAgentCore` of "
            "`Role#Policies.0.PolicyDocument`: only through "
            "`bedrock-agentcore.amazonaws.com`; it names actions that count for `data.read`.",
            "- Role `Role`, statement 2 of `Role#Policies.0.PolicyDocument`: only through "
            "`bedrock-agentcore.amazonaws.com`; it names actions that count for "
            "`data.read`, `data.write`.",
        ]

    def test_the_heading_says_what_a_service_may_do_and_what_the_list_means(self) -> None:
        """Review Q1, findings 2 and 3: a call a service makes for the agent uses the
        agent's credentials too, and the capabilities are read from the actions alone."""
        lines = _section(format_markdown(_report(_grant())))

        (heading,) = [line for line in lines if line.startswith(HEADING)]
        assert heading == (
            "**Not counted.** These statements allow a call only when the named service "
            "makes it. A call the agent makes directly gets nothing from them; a service "
            "the agent can drive may use them on the agent's behalf, and the scanner lists "
            "them and does not follow that route. Each names actions that count for the "
            "capabilities shown:"
        )
        assert "own credentials" not in "\n".join(lines)
        assert "would have given" not in "\n".join(lines)

    def test_the_list_follows_the_reach_and_precedes_what_was_not_evaluated(self) -> None:
        lines = _section(format_markdown(_report(_grant(), gap=True)))

        table = next(number for number, line in enumerate(lines) if line.startswith("| Capability"))
        listed = next(number for number, line in enumerate(lines) if line.startswith(HEADING))
        gap = next(
            number for number, line in enumerate(lines) if line.startswith("**Not evaluated")
        )
        assert table < listed < gap

    def test_hostile_names_stay_inside_their_code_spans(self) -> None:
        report = _report(_grant(role=HOSTILE_ROLE, policy=HOSTILE_POLICY, sid=HOSTILE_SID))
        lines = _section(format_markdown(report))

        (line,) = [entry for entry in lines if entry.startswith("- Role ")]
        assert line == (
            f"- Role {md_code_span(HOSTILE_ROLE)}, statement 0 {md_code_span(HOSTILE_SID)} of "
            f"{md_code_span(HOSTILE_POLICY)}: only through {md_code_span(SERVICE)}; it names "
            "actions that count for `data.read`."
        )
        # No line of the section was forged by a name
        assert not any(entry.startswith("#") and "Forged" in entry for entry in lines)

    def test_a_block_with_no_grant_set_aside_has_no_such_line(self) -> None:
        with_one = format_markdown(_report(_grant()))
        without = format_markdown(_report())

        assert HEADING not in without
        removed = [line for line in with_one.splitlines() if line not in without.splitlines()]
        assert removed and all(
            line.startswith((HEADING, "- Role ")) or line == "" for line in removed
        )


class TestJson:
    @pytest.mark.parametrize("count", [0, 1, 2])
    def test_the_key_is_there_exactly_when_the_list_is_not_empty(self, count: int) -> None:
        grants = tuple(_grant(statement_index=index) for index in range(count))
        (block,) = json.loads(format_json(_report(*grants)))["agent_blast_radius"]

        assert ("set_aside" in block) is (count > 0)
        assert [entry["statement_index"] for entry in block.get("set_aside", [])] == list(
            range(count)
        )

    def test_a_block_without_one_has_the_keys_it_always_had(self) -> None:
        (block,) = json.loads(format_json(_report()))["agent_blast_radius"]

        assert list(block) == [
            "agent",
            "kind",
            "roles",
            "reach",
            "aggregated",
            "truncated",
            "not_evaluable",
        ]

    def test_the_list_changes_nothing_else_in_the_report(self) -> None:
        with_one = json.loads(format_json(_report(_grant())))
        without = json.loads(format_json(_report()))
        del with_one["agent_blast_radius"][0]["set_aside"]

        assert with_one == without

    def test_the_item_is_the_one_the_model_writes(self) -> None:
        grant = replace(_grant(), sid="S")
        (block,) = json.loads(format_json(_report(grant)))["agent_blast_radius"]

        assert block["set_aside"] == [grant.to_dict()]

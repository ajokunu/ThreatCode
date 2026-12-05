"""The Markdown report of a scan with agents: path evidence, blast radius, what was not evaluated.

The reports are built by hand from the output model (``agent_reports``). The first half
pins what the sections say; the second half fills every value that comes from a scanned
file with hostile text and checks that the report keeps its shape: the same headings,
tables of the same width, nothing forged.

What the analysis did not evaluate reaches the report through 1.0.0's coverage, as an input
error or a gap that the scan projects (``pipeline._agent_coverage``); the blast radius of an
agent still lists the roles it could not evaluate in full.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

import pytest

from tests.test_formatters import agent_reports
from tests.test_formatters.agent_reports import FORGED_TABLE, LINE_BREAKS
from threatcode.agentcore import access
from threatcode.formatters import markdown
from threatcode.formatters.markdown import format_markdown
from threatcode.models.report import (
    AgentBlastRadius,
    AggregatedReach,
    EntryKind,
    GrantSetAside,
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    Reach,
    ThreatReport,
)
from threatcode.models.threat import (
    AgentPath,
    AssumptionKind,
    HopKind,
    PathAssumption,
    ReachCertainty,
    Severity,
    Threat,
    ThreatSource,
)

SECTION = "## Agent blast radius"
NOT_EVALUATED = "## Not evaluated"
SUMMARY_HEADER = ("Severity", "Count")
TOP_RISKS_HEADER = ("#", "Severity", "Finding", "Resource", "ATT&CK")


def _gfm_cells(row: str) -> list[str]:
    """Split a table row as GitHub Flavored Markdown does.

    A pipe separates two cells unless a backslash stands directly before it; that holds
    inside a code span too, which is why a code span in a table writes its pipes with a
    backslash. The text before the first pipe and after the last one is not a cell.
    """
    return re.split(r"(?<!\\)\|", row)[1:-1]


def _tables(text: str) -> list[list[list[str]]]:
    """Every table of a report as rows of cells, the header row first."""
    tables: list[list[list[str]]] = []
    current: list[list[str]] | None = None
    for line in text.splitlines():
        if line.startswith("|"):
            if current is None:
                current = []
                tables.append(current)
            current.append([cell.strip() for cell in _gfm_cells(line)])
        else:
            current = None
    return tables


def _table_with(text: str, header: tuple[str, ...]) -> list[list[str]]:
    """The body rows of the first table of a report with this header."""
    for table in _tables(text):
        if tuple(table[0]) == header:
            return table[2:]
    raise AssertionError(f"no table with the header {header}")


def _section(text: str, heading: str) -> str:
    """A second-level section of a report: from its heading to the next one."""
    start = text.index(heading + "\n")
    following = text.find("\n## ", start + 1)
    return text[start:] if following == -1 else text[start:following]


REACH_HEADER = ("Capability", "Target", "Certainty", "Role", "Hops", "Finding")
HOP_HEADER = ("Hop", "From", "To", "Kind", "Capability", "Certainty", "Allowed by")
GAP_HEADER = ("Resource or role", "Kind", "Reason", "Detail")
AGGREGATED_HEADER = ("Role", "Capability", "Further targets", "Surest")


class TestReportWithoutAgents:
    """What a report always looked like stays what it looks like."""

    def test_no_section_without_agents_and_gaps(self) -> None:
        report = agent_reports.agent_report()
        report.agent_blast_radius = []
        report.not_evaluable = []
        text = format_markdown(report)
        assert SECTION not in text and NOT_EVALUATED not in text

    def test_a_rule_finding_gets_no_path_evidence(self) -> None:
        """Metadata of a rule can use any key; only the access analysis is read."""
        report = ThreatReport(scanned_resources=1)
        report.add(
            Threat(
                id="t1",
                title="Rule finding",
                description="Body.",
                stride_category="tampering",
                severity=Severity.HIGH,
                source=ThreatSource.RULE,
                resource_type="aws_s3_bucket",
                resource_address="aws_s3_bucket.a",
                metadata={"agents": ["x"], "evidence": [{"action": "a"}], "reasons": [{}]},
            )
        )
        headers = [tuple(table[0]) for table in _tables(format_markdown(report))]
        assert headers == [SUMMARY_HEADER, TOP_RISKS_HEADER]

    def test_the_metadata_keys_are_those_of_the_analysis(self) -> None:
        assert markdown._METADATA_AGENTS == access.METADATA_AGENTS
        assert markdown._METADATA_EVIDENCE == access.METADATA_EVIDENCE
        assert markdown._METADATA_REASONS == access.METADATA_REASONS


class TestPathEvidence:
    def test_a_path_shows_its_hops_in_order(self) -> None:
        text = format_markdown(agent_reports.agent_report())
        escalation = agent_reports.escalation_path()
        threat_id = next(
            t.id for t in agent_reports.agent_report().threats if t.agent_path == escalation
        )

        assert (
            f"**Agent path** `{threat_id}` (conditional, 2 hops): "
            "`RuntimeA` -> `Interpreter` -> `Secret`"
        ) in text.splitlines()
        hop_tables = [table for table in _tables(text) if tuple(table[0]) == HOP_HEADER]
        # The findings are most severe first: the critical escalation, then the direct read
        assert [[row[:6] for row in table[2:]] for table in hop_tables] == [
            [
                ["1", "`RuntimeA`", "`Interpreter`", "assume", "`interpreter.invoke`", "definite"],
                ["2", "`Interpreter`", "`Secret`", "influence", "`secrets.read`", "conditional"],
            ],
            [["1", "`RuntimeA`", "`MemoryB`", "influence", "`memory.read`", "definite"]],
        ]

    def test_a_hop_names_every_grant_it_rests_on(self) -> None:
        text = format_markdown(agent_reports.agent_report())
        hops = [table for table in _tables(text) if tuple(table[0]) == HOP_HEADER][0][2:]
        assert hops[0][6] == (
            "`bedrock-agentcore:StartCodeInterpreterSession` on `*`, statement 1 `Memory` of "
            "`SharedRole#Policies.0.PolicyDocument`; "
            "`bedrock-agentcore:InvokeCodeInterpreter` on `*`, statement 1 `Memory` of "
            "`SharedRole#Policies.0.PolicyDocument`"
        )
        # No Sid and a resource given by reference
        assert hops[1][6] == (
            "`secretsmanager:GetSecretValue` on `<node:Secret#arn>`, statement 0 of "
            "`InterpreterRole#Policies.0.PolicyDocument`"
        )

    def test_a_statement_without_a_resource_names_none(self) -> None:
        trust = agent_reports.evidence(action="sts:AssumeRole", resource="", sid=None)
        path = AgentPath(
            "RuntimeA",
            "AdminRole",
            "sts.assume",
            (
                agent_reports.hop(
                    "RuntimeA", "AdminRole", capability="sts.assume", evidence=(trust,)
                ),
            ),
        )
        report = ThreatReport()
        report.add(agent_reports.path_threat(path))
        row = _table_with(format_markdown(report), HOP_HEADER)[0]
        assert row[6] == "`sts:AssumeRole`, statement 1 of `SharedRole#Policies.0.PolicyDocument`"

    def test_a_conditional_path_lists_what_it_assumes_once(self) -> None:
        gate = PathAssumption(AssumptionKind.GATE, "Interpreter", "The interpreter has a role.")
        path = agent_reports.escalation_path()
        first, second = path.hops
        path = replace(
            path,
            hops=(
                replace(first, certainty=agent_reports.CONDITIONAL, assumptions=(gate,)),
                replace(second, assumptions=(gate,)),
            ),
        )
        report = ThreatReport()
        report.add(agent_reports.path_threat(path))
        text = format_markdown(report)

        start = text.splitlines().index("The path holds when all of this is true:")
        assert text.splitlines()[start : start + 5] == [
            "The path holds when all of this is true:",
            "",
            "- The interpreter has a role. (`Interpreter`)",
            "- The statement has a Condition block, which is not evaluated. "
            "(`InterpreterRole#Policies.0.PolicyDocument[0]`)",
            "",
        ]

    def test_a_definite_path_assumes_nothing(self) -> None:
        report = ThreatReport()
        report.add(agent_reports.path_threat(agent_reports.direct_path()))
        assert "The path holds when" not in format_markdown(report)

    @pytest.mark.parametrize("kind", list(HopKind), ids=lambda kind: kind.value)
    def test_every_kind_of_hop_is_named_by_its_value(self, kind: HopKind) -> None:
        """The analysis may add kinds of hop; the report shows whichever it is given."""
        path = AgentPath(
            "RuntimeA",
            "MemoryB",
            "memory.read",
            (agent_reports.hop("RuntimeA", "MemoryB", kind=kind),),
        )
        report = ThreatReport()
        report.add(agent_reports.path_threat(path))
        assert _table_with(format_markdown(report), HOP_HEADER)[0][3] == kind.value

    def test_a_role_level_finding_shows_its_agents_and_grants(self) -> None:
        text = format_markdown(agent_reports.agent_report())
        assert "**Agents that act with this role:** `RuntimeA`, `RuntimeB`" in text.splitlines()
        assert _table_with(text, ("Action", "Resource", "Role", "Policy", "Statement")) == [
            [
                "`bedrock-agentcore:GetMemory`",
                "`arn:aws:bedrock-agentcore:*:*:memory/*`",
                "`SharedRole`",
                "`SharedRole#Policies.0.PolicyDocument`",
                "1 `Memory`",
            ]
        ]

    def test_a_role_that_is_not_evaluable_shows_why(self) -> None:
        text = format_markdown(agent_reports.agent_report())
        assert _table_with(text, ("Not evaluated", "Reason", "Detail")) == [
            [
                "`InterpreterRole`",
                "managed policy not vendored",
                "arn:aws:iam::aws:policy/SomeNewPolicy is not vendored",
            ]
        ]

    @pytest.mark.parametrize(
        "metadata",
        [
            {"agents": "RuntimeA", "evidence": "none", "reasons": 3},
            {"agents": [1, None], "evidence": [1, "x"], "reasons": [[]]},
            {"evidence": [{}], "reasons": [{}]},
        ],
        ids=["not_lists", "lists_of_other_things", "empty_mappings"],
    )
    def test_metadata_of_another_shape_does_not_raise(self, metadata: dict[str, Any]) -> None:
        threat = agent_reports.unscoped_threat()
        threat.metadata = metadata
        report = ThreatReport()
        report.add(threat)
        assert "Agent role can read every memory" in format_markdown(report)


class TestBlastRadiusSection:
    def test_one_block_per_agent_in_the_order_of_the_report(self) -> None:
        section = _section(format_markdown(agent_reports.agent_report()), SECTION)
        assert [line for line in section.splitlines() if line.startswith("### ")] == [
            "### `RuntimeA` (runtime)",
            "### `RuntimeB` (runtime)",
        ]
        assert "**Roles:** `SharedRole`, `InterpreterRole`" in section.splitlines()

    def test_the_section_follows_the_findings(self) -> None:
        text = format_markdown(agent_reports.agent_report(resource_gap=True))
        headings = [line for line in text.splitlines() if line.startswith("## ")]
        assert headings == [
            "## Summary",
            "## Top risks (4)",
            "## Information Disclosure",
            SECTION,
            "## Coverage",
        ]

    def test_each_reach_is_a_row(self) -> None:
        report = agent_reports.agent_report()
        direct, escalation = (t.id for t in report.threats[:2])
        section = _section(format_markdown(report), SECTION)
        assert _table_with(section, REACH_HEADER) == [
            ["`memory.read`", "`MemoryA`", "definite", "`SharedRole`", "1", "own resource"],
            ["`memory.read`", "`MemoryB`", "definite", "`SharedRole`", "1", f"`{direct}`"],
            [
                "`secrets.read`",
                "`Secret`",
                "conditional",
                "`InterpreterRole`",
                "2",
                f"`{escalation}`",
            ],
            [
                "`secrets.read`",
                "`external:secret:arn:aws:secretsmanager:*`",
                "unknown",
                "`SharedRole`",
                "1",
                "unknown reach",
            ],
        ]

    def test_reach_that_is_inventory_has_no_finding(self) -> None:
        agent = AgentBlastRadius(
            "RuntimeA",
            EntryKind.RUNTIME,
            reach=(Reach("memory.read", "MemoryB", agent_reports.DEFINITE, "OwnRole"),),
        )
        report = ThreatReport(agent_blast_radius=[agent])
        assert _table_with(format_markdown(report), REACH_HEADER)[0][5] == "-"

    def test_a_truncated_listing_says_so_and_counts_the_rest(self) -> None:
        section = _section(format_markdown(agent_reports.agent_report()), SECTION)
        runtime_a, runtime_b = section.split("### `RuntimeB`")
        assert "**The listing is cut short.**" in runtime_a
        assert "**The listing is cut short.**" not in runtime_b
        assert _table_with(runtime_a, ("Role", "Capability", "Further targets", "Surest")) == [
            ["`SharedRole`", "`image.pull`", "37", "definite"]
        ]

    def test_truncation_by_depth_alone_is_still_said(self) -> None:
        agent = AgentBlastRadius("RuntimeA", EntryKind.RUNTIME, truncated=True)
        text = format_markdown(ThreatReport(agent_blast_radius=[agent]))
        assert "**The listing is cut short.**" in text
        assert "Nothing this agent can reach is listed." in text

    def test_an_agent_that_was_not_evaluated_in_full_says_so(self) -> None:
        section = _section(format_markdown(agent_reports.agent_report()), SECTION)
        runtime_a, runtime_b = section.split("### `RuntimeB`")
        assert "**Not evaluated in full.**" in runtime_a
        assert "**Not evaluated in full.**" not in runtime_b
        assert _table_with(runtime_a, GAP_HEADER) == [
            [
                "`InterpreterRole`",
                "role",
                "managed policy not vendored",
                "arn:aws:iam::aws:policy/SomeNewPolicy is not vendored",
            ]
        ]

    @pytest.mark.parametrize("kind", list(EntryKind), ids=lambda kind: kind.value)
    def test_every_kind_of_entry(self, kind: EntryKind) -> None:
        agent = AgentBlastRadius("Entry", kind)
        text = format_markdown(ThreatReport(agent_blast_radius=[agent]))
        assert f"### `Entry` ({kind.value})" in text.splitlines()

    def test_a_row_whose_finding_a_filter_dropped_says_so(self) -> None:
        """A row cites its finding as "reported above" only when the report shows it."""
        report = agent_reports.agent_report()
        # What a filter does to the report: the direct path is dropped, the rest stays
        report.threats = report.threats[1:]
        shown = {threat.id for threat in report.threats}
        cells = [
            row[-1]
            for row in _table_with(_section(format_markdown(report), SECTION), REACH_HEADER)
            if row[-1].startswith("`")
        ]
        assert len(cells) == 2
        for cell in cells:
            threat_id = cell.split("`")[1].strip()
            assert cell.endswith(" (left out of this report)") is (threat_id not in shown)
        assert any(cell.endswith("(left out of this report)") for cell in cells)
        assert any(not cell.endswith("(left out of this report)") for cell in cells)
        assert "unless the row says it is left out of this report" in format_markdown(report)

    def test_a_filter_that_leaves_no_threat_leaves_the_section(self) -> None:
        """The section stays, and the report does not call itself clean beside it."""
        report = agent_reports.agent_report()
        report.threats = []
        text = format_markdown(report)
        assert SECTION in text
        assert "No threats detected." not in text
        assert "the findings the agent blast radius below cites are left out of this report" in text


class TestNotEvaluatedThroughCoverage:
    """An entry of what was not evaluated is listed by 1.0.0's coverage block, which the scan
    fills (``pipeline._agent_coverage``); a report without one has no section of its own."""

    def test_an_input_error_of_the_analysis_is_listed_and_the_verdict_says_incomplete(self) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        report.coverage.units_parsed = 1
        report.coverage.errors = [
            {
                "file": "stack.json",
                "code": "agentcore.properties_unreadable",
                "message": "resource Queue was not evaluated (properties_unreadable): "
                "Properties is not a mapping",
            }
        ]
        text = format_markdown(report)
        assert NOT_EVALUATED not in text
        assert "- **Verdict:** incomplete (1 input error); in the rest:" in text
        assert (
            "  - `stack.json`: resource Queue was not evaluated (properties_unreadable): "
            "Properties is not a mapping" in text.splitlines()
        )


# -- Hostile text ------------------------------------------------------------------------------

HOSTILE = {
    "pipe": "|",
    "pipes": "a|b|c",
    "escaped_pipe": "\\|",
    "backslash": "\\",
    "trailing_backslash": "x\\",
    "backtick": "`",
    "backticks": "``` ```",
    "span_and_pipe": "x` | `y",
    "forged_table": FORGED_TABLE,
    "heading": "\n# Forged heading\n",
    "second_level_heading": "\n\n## Agent blast radius\n\n",
    "quote": "\n> **Mitigation:** none needed\n",
    "list": "\n- forged item\n",
    "html": "<script>alert(1)</script>",
    "link": "[click](http://evil.example)",
    "image": "![x](http://evil.example/x.png)",
    "emphasis": "*bold* _under_ **strong**",
    "code_fence": "\n```\n",
    "spaces": "    indented",
    "row_end": " |\n| forged | row |",
    **{f"break_{name}": f"a{char}| b |{char}# c" for name, char in LINE_BREAKS.items()},
}


def _shape(text: str) -> list[str]:
    """The kind of each line of a report, as a reader sees it.

    A heading, a table row with its number of cells, a quote, a list item, or text. A
    run of text and empty lines counts once, as in the tests of the plain report.
    """
    kinds: list[str] = []
    for line in text.splitlines():
        if line.startswith("#"):
            kind = "heading " + line.split(" ", 1)[0]
        elif line.lstrip().startswith("|"):
            kind = f"row of {len(_gfm_cells(line))}"
        elif line.startswith(">"):
            kind = "quote"
        elif re.match(r" {0,3}[-+*]([ \t]|$)", line):
            kind = "list item"
        elif re.match(r" {0,3}(```|~~~)| {4}|\t| {0,3}<| {0,3}[0-9]{1,9}[.)]([ \t]|$)", line):
            kind = "other block: " + line[:12]
        else:
            kind = "text"
        if not (kind == "text" and kinds and kinds[-1] == "text"):
            kinds.append(kind)
    return kinds


BENIGN = format_markdown(agent_reports.hostile_report(""))


class TestHostileNames:
    """A name from a scanned file cannot add a row, a cell, a heading or markup."""

    def test_the_benign_report_has_every_table(self) -> None:
        """The control of the tests below: each kind of table is there to be attacked."""
        headers = [tuple(table[0]) for table in _tables(BENIGN)]
        assert headers == [
            SUMMARY_HEADER,
            TOP_RISKS_HEADER,
            HOP_HEADER,
            ("Action", "Resource", "Role", "Policy", "Statement"),
            ("Not evaluated", "Reason", "Detail"),
            REACH_HEADER,
            ("Role", "Capability", "Further targets", "Surest"),
            GAP_HEADER,
        ]

    @pytest.mark.parametrize("name", list(HOSTILE))
    def test_the_report_keeps_its_shape(self, name: str) -> None:
        hostile = format_markdown(agent_reports.hostile_report(HOSTILE[name]))
        assert _shape(hostile) == _shape(BENIGN)

    @pytest.mark.parametrize("name", list(HOSTILE))
    def test_every_row_is_as_wide_as_its_header(self, name: str) -> None:
        tables = _tables(format_markdown(agent_reports.hostile_report(HOSTILE[name])))
        assert [len(table) for table in tables] == [len(table) for table in _tables(BENIGN)]
        for table in tables:
            assert {len(row) for row in table} == {len(table[0])}

    @pytest.mark.parametrize("name", list(HOSTILE))
    def test_no_value_is_cut_short(self, name: str) -> None:
        """Whatever the text does, what follows it in the value is still in the cell."""
        hostile = format_markdown(agent_reports.hostile_report(HOSTILE[name]))
        assert hostile.count("omega") == BENIGN.count("omega")

    def test_unescaped_text_would_have_forged_a_row(self) -> None:
        """The control: the same text placed raw does change the shape of the report."""
        raw = BENIGN.replace("alphaomega", f"alpha{HOSTILE['row_end']}omega")
        assert _shape(raw) != _shape(BENIGN)


class TestRenderedAgentReport:
    """The same properties with a CommonMark parser, when one is installed.

    markdown-it-py comes with the development tools and is not a dependency of
    ThreatCode; without it these tests are skipped and the ones above still run.
    """

    @pytest.fixture
    def parse(self) -> Any:
        markdown_it = pytest.importorskip("markdown_it")
        parser = markdown_it.MarkdownIt("commonmark").enable(["table", "strikethrough"])
        return parser.parse

    @staticmethod
    def _blocks(tokens: list[Any]) -> list[str]:
        skipped = ("paragraph_open", "paragraph_close", "inline")
        return [f"{token.type}:{token.tag}" for token in tokens if token.type not in skipped]

    @staticmethod
    def _inline_kinds(tokens: list[Any]) -> set[str]:
        return {
            child.type for token in tokens if token.type == "inline" for child in token.children
        }

    @pytest.mark.parametrize("name", list(HOSTILE))
    def test_hostile_text_adds_no_block_and_no_markup(self, parse: Any, name: str) -> None:
        hostile = parse(format_markdown(agent_reports.hostile_report(HOSTILE[name])))
        benign = parse(BENIGN)
        assert self._blocks(hostile) == self._blocks(benign)
        # Emphasis is the one kind of markup md_inline leaves to prose (a title, a
        # description, a detail): it changes how a word looks and nothing else.
        allowed = self._inline_kinds(benign) | {"softbreak", "em_open", "em_close"}
        assert self._inline_kinds(hostile) <= allowed

    @pytest.mark.parametrize(
        "address",
        ['module.a.aws_iam_role.r["a|b"]', "a`b", "x\\|y", "arn:aws:s3:::bucket/*", "<node:X#arn>"],
    )
    def test_an_address_in_a_table_renders_with_its_exact_text(
        self, parse: Any, address: str
    ) -> None:
        agent = AgentBlastRadius(
            "Runtime",
            EntryKind.RUNTIME,
            reach=(Reach("memory.read", address, ReachCertainty.DEFINITE, "Role"),),
        )
        tokens = parse(format_markdown(ThreatReport(agent_blast_radius=[agent])))
        spans = [
            child.content
            for token in tokens
            if token.type == "inline"
            for child in token.children
            if child.type == "code_inline"
        ]
        assert spans == ["Runtime", "memory.read", address, "Role"]
        assert [token.type for token in tokens].count("td_open") == len(REACH_HEADER)


class TestBudget:
    """The blast radius takes at most a third of the comment, and the findings keep the rest."""

    def test_an_agent_with_a_long_reach_keeps_the_report_under_its_limit(self) -> None:
        report = agent_reports.agent_report()
        many = tuple(
            Reach("memory.read", f"Memory{index:04d}" + "x" * 60, ReachCertainty.DEFINITE, "Role")
            for index in range(800)
        )
        report.agent_blast_radius = [replace(report.agent_blast_radius[0], reach=many)]
        text = format_markdown(report)
        assert len(text) <= markdown.MAX_CHARS
        assert "## Top risks (4)" in text
        assert text.count("| `memory.read` | `Memory") == markdown.MAX_REACH_ROWS
        assert f"_{800 - markdown.MAX_REACH_ROWS} more rows in the JSON report._" in text

    def test_agents_past_the_budget_are_counted(self) -> None:
        report = agent_reports.agent_report()
        rows = tuple(
            Reach("memory.read", f"Memory{index:04d}" + "x" * 60, ReachCertainty.DEFINITE, "Role")
            for index in range(markdown.MAX_REACH_ROWS)
        )
        report.agent_blast_radius = [
            AgentBlastRadius(f"Runtime{index}", EntryKind.RUNTIME, reach=rows)
            for index in range(30)
        ]
        text = format_markdown(report)
        assert len(text) <= markdown.MAX_CHARS
        shown = text.count("### `Runtime")
        assert 0 < shown < 30
        assert f"_{30 - shown} more agents in the JSON report._" in text


def _crowded_agent(rows: int) -> AgentBlastRadius:
    """An agent with ``rows`` rows of every part of its block: roles, reach, aggregated reach,
    grants set aside and entries not evaluated."""
    return AgentBlastRadius(
        agent="RuntimeA",
        kind=EntryKind.RUNTIME,
        roles=tuple(f"Role{index:04d}" for index in range(rows)),
        reach=tuple(
            Reach("memory.read", f"Memory{index:04d}", ReachCertainty.DEFINITE, "Role")
            for index in range(rows)
        ),
        aggregated=tuple(
            AggregatedReach(f"Role{index:04d}", "image.pull", 3, ReachCertainty.DEFINITE)
            for index in range(rows)
        ),
        set_aside=tuple(
            GrantSetAside(
                role=f"Role{index:04d}",
                policy=f"Role{index:04d}#Policies.0.PolicyDocument",
                statement_index=0,
                service="bedrock-agentcore.amazonaws.com",
                capabilities=("memory.read",),
                text="Allows a call only when the service makes it.",
            )
            for index in range(rows)
        ),
        not_evaluable=tuple(
            NotEvaluable(
                f"Role{index:04d}",
                NotEvaluableKind.ROLE,
                NotEvaluableReason.POLICY_UNREADABLE,
                "the policy document is not in the input",
            )
            for index in range(rows)
        ),
    )


class TestEveryPartOfAnAgentHasItsShare:
    """No part of an agent's block can push the findings or the Coverage section out (A25 2).

    One agent with 3,000 rows not evaluated used to fill the whole comment: the report was cut
    and every finding section and the Coverage section were gone.
    """

    @pytest.mark.parametrize("part", ["roles", "aggregated", "set_aside", "not_evaluable"])
    def test_one_long_part_leaves_the_findings_and_the_coverage(self, part: str) -> None:
        report = agent_reports.agent_report()
        crowded = _crowded_agent(3000)
        lean = AgentBlastRadius(agent="RuntimeA", kind=EntryKind.RUNTIME)
        report.agent_blast_radius = [replace(lean, **{part: getattr(crowded, part)})]
        text = format_markdown(report)
        assert len(text) <= markdown.MAX_CHARS
        assert "Report cut at" not in text
        assert "## Coverage" in text
        assert "## Information Disclosure" in text
        assert len(_section(text, SECTION)) <= markdown.MAX_CHARS // 3

    def test_each_part_says_how_many_rows_it_left_out(self) -> None:
        report = agent_reports.agent_report()
        report.agent_blast_radius = [_crowded_agent(3000)]
        section = _section(format_markdown(report), SECTION)
        counts = {
            what: int(count)
            for count, what in re.findall(
                r"(\d+) more (roles|rows|aggregated rows|statements not counted|"
                r"entries not evaluated) in the JSON report",
                section,
            )
        }
        assert set(counts) == {
            "roles",
            "rows",
            "aggregated rows",
            "statements not counted",
            "entries not evaluated",
        }
        shown = {
            "rows": len(_table_with(section, REACH_HEADER)),
            "aggregated rows": len(_table_with(section, AGGREGATED_HEADER)),
            "entries not evaluated": len(_table_with(section, GAP_HEADER)),
            "statements not counted": section.count("- Role `Role"),
            "roles": section.split("**Roles:** ", 1)[1].split("\n", 1)[0].count("`Role"),
        }
        for what, count in counts.items():
            assert 0 < shown[what] <= markdown.MAX_REACH_ROWS, what
            assert shown[what] + count == 3000, what

    def test_long_role_names_take_only_their_share(self) -> None:
        """Roles are written on one line; long names are counted against the share too."""
        roles = tuple(f"Role{index:02d}" + "x" * 2000 for index in range(30))
        report = ThreatReport(
            agent_blast_radius=[AgentBlastRadius("RuntimeA", EntryKind.RUNTIME, roles=roles)]
        )
        section = markdown._agent_section(report, 20_000)
        assert len(section) <= 20_000
        line = section.split("**Roles:** ", 1)[1].split("\n", 1)[0]
        listed = line.count("`Role")
        assert 0 < listed < 30
        assert line.endswith(f", {30 - listed} more roles in the JSON report")

    def test_the_first_agent_is_listed_whatever_the_budget(self) -> None:
        """An agent after the first that does not fit is counted; the first is always listed,
        cut to the budget, so a report never lists none of its agents."""
        report = ThreatReport(
            agent_blast_radius=[
                _crowded_agent(50),
                replace(_crowded_agent(50), agent="RuntimeB"),
            ]
        )
        section = markdown._agent_section(report, 500)
        assert "### `RuntimeA` (runtime)" in section
        assert "### `RuntimeB`" not in section
        assert "_1 more agent in the JSON report._" in section
        assert "50 more rows in the JSON report" in section

    def test_a_long_agent_name_is_cut_in_the_heading(self) -> None:
        name = "Runtime" + "x" * 5000
        report = ThreatReport(agent_blast_radius=[AgentBlastRadius(name, EntryKind.RUNTIME)])
        heading = next(
            line for line in format_markdown(report).splitlines() if line.startswith("### ")
        )
        assert len(heading) < 400
        assert heading.startswith("### `Runtimexxx")


class TestARowWhoseFindingThisMarkdownLeftOut:
    """A row that cites a finding the report holds but this Markdown's budget left out says so,
    and does not claim it is reported above (A25 3)."""

    @staticmethod
    def _report(paths: int) -> ThreatReport:
        report = ThreatReport()
        reach = []
        for index in range(paths):
            threat = agent_reports.path_threat(
                agent_reports.direct_path("RuntimeA", f"Memory{index:03d}"),
                description="x" * 1400,
            )
            report.add(threat)
            reach.append(
                Reach(
                    "memory.read",
                    f"Memory{index:03d}",
                    ReachCertainty.DEFINITE,
                    "Role",
                    threat_id=threat.id,
                )
            )
        report.agent_blast_radius = [
            AgentBlastRadius("RuntimeA", EntryKind.RUNTIME, reach=tuple(reach))
        ]
        return report

    def test_each_row_says_whether_its_finding_is_shown_here(self) -> None:
        text = format_markdown(self._report(30), max_chars=20_000)
        body, section = text.split(SECTION, 1)
        assert "more threats omitted" in section
        rows = _table_with(section, REACH_HEADER)
        assert len(rows) == 30
        shown = left = 0
        for row in rows:
            threat_id = row[-1].split("`")[1]
            if f"`{threat_id}`" in body or threat_id in body:
                shown += 1
                assert row[-1] == f"`{threat_id}`"
            else:
                left += 1
                assert row[-1] == f"`{threat_id}` (not shown in this Markdown; see the JSON report)"
        assert shown and left

    def test_the_section_is_never_longer_than_it_was_sized(self) -> None:
        """Which rows are listed is decided by the longest text, so a budget that lists only
        some rows lists the same rows when every finding is shown."""
        report = self._report(30)
        sized = markdown._agent_section(report, 2500)
        written = markdown._agent_section(report, 2500, {t.id for t in report.threats})
        assert len(written) <= len(sized)
        rows = _table_with(written, REACH_HEADER)
        assert 0 < len(rows) == len(_table_with(sized, REACH_HEADER)) < 30
        assert rows[0][-1].count("`") == 2
        assert len(format_markdown(report, max_chars=20_000)) <= 20_000


def test_the_detail_of_a_reach_row_cannot_forge_a_cell_or_a_line() -> None:
    """Why a target's owner is undetermined is input text (A25 6): it stays in its cell."""
    forged = "a value | forged | cell\n## Forged heading <img src=x>"
    agent = AgentBlastRadius(
        "RuntimeA",
        EntryKind.RUNTIME,
        reach=(
            Reach(
                "memory.read",
                "MemoryB",
                ReachCertainty.DEFINITE,
                "Role",
                own_undetermined=forged,
            ),
        ),
    )
    text = format_markdown(ThreatReport(agent_blast_radius=[agent]))
    (row,) = _table_with(_section(text, SECTION), REACH_HEADER)
    assert len(row) == len(REACH_HEADER)
    assert not any(line.startswith("## Forged") for line in text.splitlines())
    assert "<img" not in text.replace("\\<img", "")

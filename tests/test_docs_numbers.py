"""The table of rules and the numbers in ``docs/agentcore.md`` equal what the code says.

The page says that its table of rules was generated from the rule file, and states
limits and counts in its prose. A hand edit of a row or of a number, or a change of the
code that leaves the page behind, fails here. Every number is read from the sentence that
states it, and a sentence that is reworded fails the test, so a number cannot drop out of
the check unnoticed.

Numbers inside the ``doc-example`` blocks are checked by ``test_docs_examples.py``, which
runs the commands and compares the output. A number with no single source in the code is
not checked here: the seven optional keys of the ``misconfig`` section of ``fs`` and ``repo``, and
the three fixtures of the plan paragraph (each is a count of a list the page itself
names).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

import click
import pytest
import yaml
from click.testing import CliRunner

from threatcode.agentcore import access
from threatcode.cli import EXIT_INCOMPLETE_SCAN, EXIT_USAGE_ERROR, cli
from threatcode.iam.assembly import _ASSUME_ACTIONS
from threatcode.iam.roles import MAX_ALTERNATIVES
from threatcode.models.report import NotEvaluableClass, NotEvaluableKind
from threatcode.models.threat import CONDITIONAL_CONFIDENCE, DEFINITE_CONFIDENCE, HopKind

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "docs" / "agentcore.md"
RULES = (
    ROOT / "src" / "threatcode" / "engine" / "rules" / "builtin" / "aws" / "bedrock_agentcore.yml"
)
MANIFEST = ROOT / "src" / "threatcode" / "agentcore" / "data" / "snapshots" / "manifest.json"
POLICIES = (
    ROOT
    / "src"
    / "threatcode"
    / "agentcore"
    / "data"
    / "snapshots"
    / "managed_policies"
    / "documents"
)
PASSROLE = ROOT / "tests" / "fixtures" / "agentcore" / "passrole_privesc" / "template.json"

WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6}


def _page() -> str:
    return PAGE.read_text(encoding="utf-8")


def _number(text: str) -> int:
    """A number as the page writes it: digits, a word up to six, or ``one million``."""
    if text == "one million":
        return 1_000_000
    return int(text) if text.isdigit() else WORDS[text.lower()]


def stated(pattern: str, text: str | None = None) -> str:
    """The one group of ``pattern`` in the page; fails when it matches not exactly once."""
    found = re.findall(pattern, _page() if text is None else text)
    assert len(found) == 1, f"the page has no sentence for {pattern!r}, or has more than one"
    return str(found[0])


def _section(heading: str) -> str:
    """The text of the ``## heading`` section of the page, up to the next ``## ``."""
    match = re.search(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", _page(), re.M | re.S)
    assert match, f"no section {heading!r}"
    return match.group(1)


def _table(text: str, header: str) -> list[list[str]]:
    """The rows of the table whose header line starts with ``header``, as cells."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(header))
    rows: list[list[str]] = []
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    return rows


def _rules() -> list[dict[str, object]]:
    rules = yaml.safe_load(RULES.read_text(encoding="utf-8"))["rules"]
    assert isinstance(rules, list)
    return rules


class TestTableOfRules:
    def test_every_row_is_the_rule_of_the_file(self) -> None:
        rows = _table(_section("The single-resource rules"), "| Rule id")
        shown = [(row[0].strip("`"), row[1], row[2]) for row in rows]
        expected = [(str(r["id"]), str(r["title"]), str(r["severity"])) for r in _rules()]
        assert shown == expected

    def test_the_count_is_the_number_of_rules(self) -> None:
        assert _number(stated(r"yml` holds (\d+) rules")) == len(_rules())


def _evidence_of_the_first_hop() -> int:
    result = CliRunner().invoke(cli, ["scan", str(PASSROLE), "--no-llm", "-f", "json"])
    document = json.loads(result.stdout)
    threat = next(t for t in document["threats"] if t["rule_id"] == "AGENTCORE_PATH_SECRETS_READ")
    return len(threat["path"]["hops"][0]["evidence"])


def _exit_code_of_the_example() -> int:
    return CliRunner().invoke(cli, ["scan", str(PASSROLE), "--no-llm", "-f", "markdown"]).exit_code


def _managed_policies_in_the_manifest() -> int:
    files = json.loads(MANIFEST.read_text(encoding="utf-8"))["files"]
    count = sum(1 for entry in files if entry["kind"] == "managed-policy")
    assert count == len(list(POLICIES.glob("*.json")))
    return count


# (the pattern of the sentence that states the number, what the code says)
NUMBERS: dict[str, tuple[str, Callable[[], int]]] = {
    "managed policies": (
        r"documents of (\d+) AWS managed policies",
        _managed_policies_in_the_manifest,
    ),
    "managed policies in the limits": (
        r"other than the (\d+) whose documents",
        _managed_policies_in_the_manifest,
    ),
    "assume depth": (r"at most (\w+) `assume` hops", lambda: access.MAX_ASSUME_DEPTH),
    "path findings per entry": (
        r"gets at most (\d+) path findings",
        lambda: access.MAX_PATH_THREATS_PER_ENTRY,
    ),
    "rows per entry": (r"at most (\d+) rows are listed", lambda: access.MAX_LISTED_REACH_PER_ENTRY),
    "rows before aggregation": (
        r"Past (\d+) rows the remaining",
        lambda: access.MAX_LISTED_REACH_PER_ENTRY,
    ),
    "hops in the whole walk": (r"no more than (one million) hops", lambda: access.MAX_REACH_VISITS),
    "ways of an Fn::If": (r"up to (\d+) ways", lambda: MAX_ALTERNATIVES),
    "kinds of hop": (r"has one of (\w+) kinds", lambda: len(HopKind)),
    "classes of reason": (r"belongs to one of (\w+) classes", lambda: len(NotEvaluableClass)),
    "actions that assume a role": (
        r"for one of the (\w+) actions that assume a role",
        lambda: len(_ASSUME_ACTIONS),
    ),
    "evidence entries": (r"list has (\w+) entries on the first hop", _evidence_of_the_first_hop),
    "exit code of the example": (
        r"exits with code (\d+), because it found",
        _exit_code_of_the_example,
    ),
    "exit code of a key that matches nothing": (
        r"are errors, with exit code (\d+)\.",
        lambda: click.UsageError.exit_code,
    ),
    "exit code of an incomplete scan": (
        r"Code (\d+) takes precedence",
        lambda: EXIT_INCOMPLETE_SCAN,
    ),
}


@pytest.mark.parametrize("name", sorted(NUMBERS))
def test_a_number_of_the_prose_is_the_one_of_the_code(name: str) -> None:
    pattern, source = NUMBERS[name]
    assert _number(stated(pattern)) == source(), name


def test_the_snapshot_date_is_the_one_of_the_manifest() -> None:
    retrieved = json.loads(MANIFEST.read_text(encoding="utf-8"))["retrieved"]
    assert stated(r"snapshot was retrieved on (\d{4}-\d\d-\d\d)") == retrieved


def test_the_confidences_of_the_certainty_table() -> None:
    rows = {row[0].strip("`"): row for row in _table(_section("Certainty"), "| Certainty")}
    assert float(rows["definite"][2]) == DEFINITE_CONFIDENCE
    assert float(rows["conditional"][2]) == CONDITIONAL_CONFIDENCE


def test_the_kinds_of_hop_are_the_table_rows() -> None:
    rows = _table(_section("How to read a path finding"), "| Kind")
    assert [row[0].strip("`") for row in rows] == [kind.value for kind in HopKind]


def test_the_exit_codes_of_the_table() -> None:
    rows = {int(row[0]): row[1] for row in _table(_page(), "| Code | Meaning")}
    assert sorted(rows) == [0, 1, EXIT_USAGE_ERROR, EXIT_INCOMPLETE_SCAN]
    assert rows[EXIT_USAGE_ERROR].startswith("Usage error")
    assert rows[EXIT_INCOMPLETE_SCAN].startswith("The scan is incomplete")


def test_the_api_reference_lists_every_kind_and_class_of_an_entry_not_evaluated() -> None:
    page = (ROOT / "docs" / "api-reference.md").read_text(encoding="utf-8")
    (kinds,) = re.findall(r"^  `kind` is (.+)$", page, re.MULTILINE)
    (classes,) = re.findall(r"^  `reason_class` is (.+)$", page, re.MULTILINE)
    assert re.findall(r"`(\w+)` for ", kinds) == [kind.value for kind in NotEvaluableKind]
    assert set(re.findall(r"`(\w+)`", classes)) == {value.value for value in NotEvaluableClass}

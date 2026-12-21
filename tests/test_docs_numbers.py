"""The table of rules and the numbers in ``docs/agentcore.md`` equal what the code says.

The page says that its table of rules was generated from the rule file, and states
limits and counts in its prose. A hand edit of a row or of a number, or a change of the
code that leaves the page behind, fails here. Every number is read from the sentence that
states it, and a sentence that is reworded fails the test, so a number cannot drop out of
the check unnoticed.

Numbers inside the ``doc-example`` blocks are checked by ``test_docs_examples.py``, which
runs the commands and compares the output. A number with no single source in the code is
not checked here: the three fixtures of the plan paragraph (each is a count of a list the
page itself names). The exit codes and path counts of the measured examples are read from
real scans of the inputs the page names.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from functools import cache
from pathlib import Path

import click
import pytest
import yaml
from click.testing import CliRunner

from threatcode.agentcore import access
from threatcode.agentcore.unread_settings import settings_not_collected
from threatcode.cli import cli
from threatcode.iam.roles import MAX_ALTERNATIVES
from threatcode.models.report import NotEvaluableClass, NotEvaluableKind
from threatcode.models.threat import CONDITIONAL_CONFIDENCE, DEFINITE_CONFIDENCE, HopKind
from threatcode.pipeline import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE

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
BOUNDARY = ROOT / "tests" / "fixtures" / "agentcore" / "permissions_boundary" / "template.json"
SHARED = ROOT / "tests" / "fixtures" / "agentcore" / "shared_wildcard_role" / "template.json"
LAB = ROOT / "lab" / "agentcore" / "cloudformation" / "vulnerable.yml"
LAB_BOUNDARY = ROOT / "lab" / "agentcore" / "iam" / "lab-permissions-boundary.json"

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


@cache
def _scan(*arguments: str) -> tuple[int, dict[str, object]]:
    """The exit code and the JSON report of ``threatcode scan`` with these arguments."""
    result = CliRunner().invoke(cli, ["scan", *arguments, "--no-llm", "-f", "json", "-o", "-"])
    return result.exit_code, json.loads(result.stdout)


def _agent_paths(document: dict[str, object]) -> list[dict[str, object]]:
    threats = document["threats"]
    assert isinstance(threats, list)
    return [t for t in threats if str(t["rule_id"]).startswith("AGENTCORE_PATH_")]


def _evidence_of_the_first_hop() -> int:
    _code, document = _scan(str(PASSROLE))
    threat = next(
        t for t in _agent_paths(document) if t["rule_id"] == "AGENTCORE_PATH_SECRETS_READ"
    )
    return len(threat["agent_path"]["hops"][0]["evidence"])


def _exit_code_of_the_example() -> int:
    return CliRunner().invoke(cli, ["scan", str(PASSROLE), "--no-llm", "-f", "markdown"]).exit_code


def _exit_code_of_an_unmatched_key() -> int:
    key = f"no_such_policy={LAB_BOUNDARY}"
    return _scan(str(BOUNDARY), "--managed-policy", key)[0]


def _exit_code_of_the_unreadable_trust_policy(tmp: Path) -> int:
    (text,) = re.findall(
        r'<!-- doc-input: name="agent.json" -->\n```json\n(.*?)\n```', _page(), re.S
    )
    path = tmp / "agent.json"
    path.write_text(text, encoding="utf-8")
    return _scan(str(path), "--fail-on", "none")[0]


def _lab(*gate: str) -> tuple[int, list[dict[str, object]]]:
    code, document = _scan(str(LAB), *gate)
    return code, _agent_paths(document)


def _count(paths: list[dict[str, object]], certainty: str, severity: str | None = None) -> int:
    return sum(
        1
        for t in paths
        if t["agent_path"]["certainty"] == certainty and severity in (None, t["severity"])
    )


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
    "agent paths per entry": (
        r"gets at most (\d+) agent paths",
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
    "evidence entries": (r"list has (\w+) entries on the first hop", _evidence_of_the_first_hop),
    "exit code of the example": (
        r"exits with code (\d+), because it found",
        _exit_code_of_the_example,
    ),
    "exit code of a key that matches nothing": (
        r"names the key, and the scan ends with exit code (\d+)\.",
        _exit_code_of_an_unmatched_key,
    ),
    "exit code of a refused key": (
        r"are refused the same way: exit code (\d+), a message",
        lambda: click.UsageError.exit_code,
    ),
    "agent paths of the lab template": (
        r"so all (\d+) of its agent paths are conditional",
        lambda: _count(_lab()[1], "conditional"),
    ),
    "medium paths of the lab template": (
        r"are conditional \((\d+) medium and",
        lambda: _count(_lab()[1], "conditional", "medium"),
    ),
    "low paths of the lab template": (
        r"medium and (\d+) low\), and its scan",
        lambda: _count(_lab()[1], "conditional", "low"),
    ),
    "exit code of the lab template": (
        r"its scan exits (\d+) under the default gate and",
        lambda: _lab()[0],
    ),
    "exit code of the lab template at medium": (
        r"and (\d+) under `--fail-on medium`\.",
        lambda: _lab("--fail-on", "medium")[0],
    ),
    "definite paths of the shared role": (
        r"has (\d+) definite agent paths",
        lambda: _count(_agent_paths(_scan(str(SHARED))[1]), "definite"),
    ),
    "high paths of the shared role": (
        r"definite agent paths, (\d+) high",
        lambda: _count(_agent_paths(_scan(str(SHARED))[1]), "definite", "high"),
    ),
    "medium paths of the shared role": (
        r"high and (\d+) medium, and its scan",
        lambda: _count(_agent_paths(_scan(str(SHARED))[1]), "definite", "medium"),
    ),
    "exit code of the shared role": (
        r"and its scan exits (\d+) under the default gate\.",
        lambda: _scan(str(SHARED))[0],
    ),
}


@pytest.mark.parametrize("name", sorted(NUMBERS))
def test_a_number_of_the_prose_is_the_one_of_the_code(name: str) -> None:
    pattern, source = NUMBERS[name]
    assert _number(stated(pattern)) == source(), name


def test_every_agent_path_of_the_lab_template_is_conditional() -> None:
    _code, paths = _lab()
    assert paths
    assert _count(paths, "conditional") == len(paths)


def test_the_unreadable_trust_policy_ends_the_scan_whatever_the_gate(tmp_path: Path) -> None:
    pattern = r"The scan ends with code (\d+), also with `--fail-on none`"
    code = _exit_code_of_the_unreadable_trust_policy(tmp_path)
    assert _number(stated(pattern)) == code == EXIT_USAGE


def test_the_snapshot_date_is_the_one_of_the_manifest() -> None:
    retrieved = json.loads(MANIFEST.read_text(encoding="utf-8"))["retrieved"]
    assert stated(r"snapshot was retrieved on (\d{4}-\d\d-\d\d)") == retrieved


def test_the_confidences_of_the_certainty_table() -> None:
    rows = {row[0].strip("`"): row for row in _table(_section("Certainty"), "| Certainty")}
    assert float(rows["definite"][2]) == DEFINITE_CONFIDENCE
    assert float(rows["conditional"][2]) == CONDITIONAL_CONFIDENCE


def test_the_kinds_of_hop_are_the_table_rows() -> None:
    rows = _table(_section("How to read an agent path"), "| Kind")
    assert [row[0].strip("`") for row in rows] == [kind.value for kind in HopKind]


def test_the_exit_codes_of_the_table() -> None:
    rows = {int(row[0]): row[1] for row in _table(_page(), "| Code | Meaning")}
    assert sorted(rows) == [EXIT_OK, EXIT_FINDINGS, EXIT_USAGE]
    assert rows[EXIT_FINDINGS].startswith("A finding or an agent path at or above")
    assert rows[EXIT_USAGE].startswith("The scan cannot be trusted")


def test_the_api_reference_lists_every_kind_and_class_of_an_entry_not_evaluated() -> None:
    page = (ROOT / "docs" / "api-reference.md").read_text(encoding="utf-8")
    (kinds,) = re.findall(r"^  `kind` is (.+)$", page, re.MULTILINE)
    (classes,) = re.findall(r"^  `reason_class` is (.+)$", page, re.MULTILINE)
    assert re.findall(r"`(\w+)` for ", kinds) == [kind.value for kind in NotEvaluableKind]
    assert set(re.findall(r"`(\w+)`", classes)) == {value.value for value in NotEvaluableClass}


def _named(listed: str) -> list[str]:
    """The items of a list as the page writes it: ``a, b and c``."""
    return re.split(r", | and ", listed)


def test_the_kinds_of_the_settings_entry_are_the_ones_of_the_code() -> None:
    """The kinds a snapshot's ``settings_not_collected`` entries can name, from the code."""
    listed = stated(r"On this version the kinds are ([^;]+);")
    expected = sorted(unread.kind for unread in settings_not_collected().values())
    assert sorted(_named(listed)) == expected


def test_the_rules_evaluated_on_the_collected_values_only_are_the_ones_of_the_code() -> None:
    listed = stated(r"The only such rule on this version is (.+?), which reads the values")
    expected = sorted(
        {
            rule
            for unread in settings_not_collected().values()
            for rule in (*unread.on_collected, *unread.on_withheld)
        }
    )
    assert sorted(name.strip("`") for name in _named(listed)) == expected

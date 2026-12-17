"""``corpus/agentcore/results.json`` is consistent, and the page states exactly its figures.

The section "What a run on public samples showed" of ``docs/agentcore.md`` quotes the
counts of the file. A hand edit of a number in a table or in a sentence, or a reworded
sentence, fails here.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from tests.test_corpus.loading import CORPUS_DIR, load_corpus_script

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "docs" / "agentcore.md"
SECTION = "What a run on public samples showed"
FAMILIES = ("attack_paths", "unscoped", "role", "resource")
LABELS = {
    "attack_paths": "Attack paths",
    "unscoped": "Wildcard grants on an agent's role",
    "role": "Rules on an agent's role",
    "resource": "Rules on a single AgentCore resource",
}
FIRST_LABELS = {
    "attack_paths": "Attack paths (`AGENTCORE_PATH_*`)",
    "unscoped": "Wildcard grants on an agent's role (`AGENTCORE_UNSCOPED_*`)",
    "role": LABELS["role"],
    "resource": LABELS["resource"],
}
CAUSES = {
    "own_image_repository": (
        "The agent's own image repository, named by its container URI, reported as not its own"
    ),
    "own_memory_in_environment": (
        "The agent's own memory, named in an environment variable, reported as not its own"
    ),
    "gateway_behind_enforcing_engine": (
        "A gateway behind an enforcing policy engine reported as definite"
    ),
    "update_needs_passrole": (
        "An update that needs `iam:PassRole` reported as definite where the input does not "
        "show that permission"
    ),
    "delete_memory_as_self_modify": (
        "Deleting a memory counted as the agent changing its own controls"
    ),
    "memory_arn_with_slash_star": "One memory's ARN followed by `/*` reported as a wildcard",
}
FAMILY_CELLS = {"attack_paths": "Attack paths", "unscoped": "Wildcard grants"}


def _results() -> dict[str, Any]:
    data = json.loads((CORPUS_DIR / "results.json").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _section() -> str:
    text = PAGE.read_text(encoding="utf-8")
    match = re.search(rf"^## {re.escape(SECTION)}\n(.*?)(?=^## |\n---\n|\Z)", text, re.M | re.S)
    assert match, f"no section {SECTION!r}"
    return match.group(1)


def _table(text: str, header: str) -> list[list[str]]:
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(header))
    rows: list[list[str]] = []
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    return rows


def _stated(pattern: str) -> tuple[str, ...]:
    """The groups of ``pattern`` in the section; fails unless it matches exactly once."""
    found = [m.groups() for m in re.finditer(pattern, _section(), re.S)]
    assert len(found) == 1, f"the section has no sentence for {pattern!r}, or has more than one"
    return found[0]


def _subsection(title: str) -> str:
    parts = re.split(r"^### ", _section(), flags=re.M)
    return next(part for part in parts if part.startswith(title))


def _ratio(value: float) -> str:
    return f"{value:.3f}"


def _interval(pair: list[float]) -> str:
    return f"{_ratio(pair[0])} to {_ratio(pair[1])}"


class TestConsistency:
    def test_each_family_adds_up(self) -> None:
        data = _results()
        for scan in ("first_scan", "second_scan"):
            for name in FAMILIES:
                family = data[scan]["families"][name]
                assert (
                    family["true"] + family["false"] + family["cannot_tell"] == family["findings"]
                )

    def test_the_scans_add_up_to_their_totals(self) -> None:
        data = _results()
        for scan, total in (("first_scan", 809), ("second_scan", 792)):
            families = data[scan]["families"]
            assert sum(families[name]["findings"] for name in FAMILIES) == total
            assert data[scan]["findings"] == total

    def test_the_causes_add_up_to_the_false_labels(self) -> None:
        first = _results()["first_scan"]
        for name in FAMILIES:
            caused = sum(c["findings"] for c in first["causes"] if c["family"] == name)
            assert caused == first["families"][name]["false"], name
        assert {c["id"] for c in first["causes"]} == set(CAUSES)

    def test_kept_plus_labelled_again_is_the_second_total(self) -> None:
        data = _results()
        between = data["between_scans"]
        kept = between["kept_label"]
        assert (
            kept["unchanged"] + kept["description_wording"] + kept["catalog_sentences"]
            == (kept["total"])
        )
        again = between["labelled_again"]
        assert again["was_false"] + again["was_true"] == again["total"]
        assert again["was_false_unscoped"] + again["was_false_attack_paths"] == again["was_false"]
        assert again["true_after"] == again["total"]
        assert kept["total"] + again["total"] == data["second_scan"]["findings"]

    def test_gone_is_the_difference(self) -> None:
        data = _results()
        between = data["between_scans"]
        assert between["first"] == data["first_scan"]["findings"]
        assert between["second"] == data["second_scan"]["findings"]
        gone = between["gone"]
        assert gone["total"] == between["first"] - between["second"]
        assert gone["attack_paths"] + gone["unscoped"] == gone["total"]
        for name in FAMILIES:
            first = data["first_scan"]["families"][name]["findings"]
            second = data["second_scan"]["families"][name]["findings"]
            assert first - second == gone.get(name, 0), name

    def test_everything_gone_was_false_and_the_false_ones_left_are_labelled_again(self) -> None:
        data = _results()
        gone = data["between_scans"]["gone"]
        false = data["first_scan"]["families"]
        assert (
            gone["attack_paths"] + data["between_scans"]["labelled_again"]["was_false_attack_paths"]
            == (false["attack_paths"]["false"])
        )
        assert (
            gone["unscoped"] + data["between_scans"]["labelled_again"]["was_false_unscoped"]
            == (false["unscoped"]["false"])
        )

    def test_the_precision_of_each_family_is_true_over_true_plus_false(self) -> None:
        for name, family in _results()["first_scan"]["families"].items():
            expected = round(family["true"] / (family["true"] + family["false"]), 3)
            assert family["precision"] == expected, name

    def test_the_precision_with_the_undecided_counted_as_false(self) -> None:
        first = _results()["first_scan"]
        family = first["families"][first["undecided_counted_as_false"]["family"]]
        expected = round(family["true"] / (family["true"] + family["false"] + 1), 3)
        assert family["cannot_tell"] == 1
        assert first["undecided_counted_as_false"]["precision"] == expected

    def test_the_intervals_contain_their_figure(self) -> None:
        first = _results()["first_scan"]
        entries = [*first["families"].values(), first["weighted"]]
        entries.append(first["undecided_counted_as_false"])
        for entry in entries:
            low, high = entry["interval"]
            assert low <= entry["precision"] <= high
            assert 0 <= low <= high <= 1

    def test_the_corpus_is_the_one_of_the_manifest(self) -> None:
        manifest = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))
        corpus = _results()["corpus"]
        assert corpus["repositories"] == len(manifest["repositories"])
        assert corpus["units"] == sum(len(r["units"]) for r in manifest["repositories"])

    def test_the_later_scans_have_the_families_of_the_second_scan(self) -> None:
        data = _results()
        assert [scan["commit"] for scan in data["later_scans"]] == ["d306d6f", "5ecd0be"]
        for scan in data["later_scans"]:
            assert scan["families"] == data["second_scan"]["families"]
            assert scan["findings"] == data["second_scan"]["findings"]
            assert sum(scan["families"][name]["findings"] for name in FAMILIES) == scan["findings"]
            assert scan["gone"] == 0
            assert scan["new"] == 0

    def test_carried_plus_labelled_again_is_the_findings_of_a_later_scan(self) -> None:
        for scan in _results()["later_scans"]:
            again = scan["labelled_again"]
            assert scan["carried_labels"] + again["attack_paths"] == scan["findings"]
            assert again["true"] == again["attack_paths"]
            assert again["readers"] == 2

    def test_definite_plus_conditional_is_the_attack_paths(self) -> None:
        data = _results()
        paths = data["second_scan"]["families"]["attack_paths"]["findings"]
        before = data["second_scan"]["definite_attack_paths"]
        for scan in data["later_scans"]:
            assert scan["definite_attack_paths"] + scan["conditional_attack_paths"] == paths
            assert before - scan["definite_attack_paths"] == scan["became_conditional"]
            before = scan["definite_attack_paths"]

    def test_the_file_validates_against_its_schema(self) -> None:
        jsonschema = pytest.importorskip("jsonschema")
        schema = json.loads((CORPUS_DIR / "results.schema.json").read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(schema)
        errors = jsonschema.Draft202012Validator(schema).iter_errors(_results())
        assert [error.message for error in errors] == []


class TestThePageStatesTheFile:
    def test_the_table_of_the_first_scan(self) -> None:
        first = _results()["first_scan"]["families"]
        rows = _table(_subsection("The first scan"), "| Rule family | Findings")
        assert [row[0] for row in rows] == [FIRST_LABELS[name] for name in FAMILIES]
        for row, name in zip(rows, FAMILIES, strict=True):
            f = first[name]
            expected = [
                f["findings"],
                f["repositories"],
                f["true"],
                f["false"],
                f["cannot_tell"],
                _ratio(f["precision"]),
                _interval(f["interval"]),
            ]
            assert row[1:] == [str(cell) for cell in expected], name

    def test_the_table_of_causes(self) -> None:
        causes = _results()["first_scan"]["causes"]
        rows = _table(_subsection("The first scan"), "| Cause | Family | Findings")
        assert len(rows) == len(causes)
        for row, cause in zip(rows, causes, strict=True):
            assert row == [
                CAUSES[cause["id"]],
                FAMILY_CELLS[cause["family"]],
                str(cause["findings"]),
            ]

    def test_the_table_of_the_second_scan(self) -> None:
        second = _results()["second_scan"]["families"]
        rows = _table(_subsection("The second scan"), "| Rule family | Findings")
        assert [row[0] for row in rows] == [LABELS[name] for name in FAMILIES]
        for row, name in zip(rows, FAMILIES, strict=True):
            f = second[name]
            expected = [f["findings"], f["repositories"], f["true"], f["false"], f["cannot_tell"]]
            assert row[1:] == [str(cell) for cell in expected], name

    def test_the_corpus_sentences(self) -> None:
        corpus = _results()["corpus"]
        assert _stated(r"corpus is (\d+) public repositories") == (str(corpus["repositories"]),)
        assert _stated(r"with (\d+) units of infrastructure as code") == (str(corpus["units"]),)
        assert _stated(r"(\d+) scanner inputs were scanned and (\d+) could not be") == (
            str(corpus["inputs_scanned"]),
            str(corpus["inputs_not_scanned"]),
        )
        assert _stated(r"They hold (\d+) resources and (\d+) agents") == (
            str(corpus["resources"]),
            str(corpus["agents"]),
        )

    def test_the_sentences_of_the_first_scan(self) -> None:
        first = _results()["first_scan"]
        assert _stated(r"The first scan used the scanner at commit `(\w+)`, on (\S+)\.") == (
            first["commit"],
            first["date"],
        )
        assert _stated(r"labelled, not sampled: (\d+) findings") == (str(first["findings"]),)
        assert _stated(r"random (\d+) of the others a second time.*?agreed on all (\d+)\.") == (
            str(first["second_look"]["read"]),
            str(first["second_look"]["agreed"]),
        )
        undecided = first["undecided_counted_as_false"]
        assert _stated(
            r"counted as false, the last row is (\d\.\d{3}), interval (\d\.\d{3}) to (\d\.\d{3})\."
        ) == (
            _ratio(undecided["precision"]),
            _ratio(undecided["interval"][0]),
            _ratio(undecided["interval"][1]),
        )
        weighted = first["weighted"]
        assert _stated(
            r"weighted by their size: (\d\.\d{3}), interval (\d\.\d{3}) to (\d\.\d{3})\."
        ) == (
            _ratio(weighted["precision"]),
            _ratio(weighted["interval"][0]),
            _ratio(weighted["interval"][1]),
        )

    def test_the_sentences_on_the_two_readings_of_the_attack_paths(self) -> None:
        readings = _results()["first_scan"]["attack_path_readings"]
        assert readings["read"] == _results()["first_scan"]["families"]["attack_paths"]["findings"]
        assert readings["agreed"] + readings["third_readings"] == readings["read"]
        assert sorted(readings["labels_of_the_three"]) == ["cannot_tell", "false", "true"]
        assert readings["ruling"] == "false"
        assert _stated(r"They agreed on (\d+) of the (\d+) attack paths\.") == (
            str(readings["agreed"]),
            str(readings["read"]),
        )
        assert _stated(
            r"The fiftieth, the gateway behind an enforcing policy engine, was read a third "
            r"time by another Claude Opus 5\.5 labeller, the three readings gave three "
            r"different labels \(true, cannot tell and false\), and the orchestrating model "
            r"ruled it (false), because the finding stated a certainty the input does not prove\."
        ) == (readings["ruling"],)

    def test_the_sentences_of_the_second_scan(self) -> None:
        second = _results()["second_scan"]
        again = second["relabelled"]
        assert _stated(r"The second scan used the scanner at commit `(\w+)`, on (\S+),") == (
            second["commit"],
            second["date"],
        )
        assert _stated(r"labelled again, blind, without its earlier label: (\d+) findings") == (
            str(_results()["between_scans"]["labelled_again"]["total"]),
        )
        assert _stated(r"Six Claude Sonnet 5\.5 labellers read the (\d+) role-level ones") == (
            str(again["role_level"]),
        )
        assert again["sonnet_labellers"] == 6
        assert _stated(
            r"labellers read the (\d+) role-level ones, and two Claude Opus 5\.5 "
            r"labellers read the (\d+) attack paths"
        ) == (
            str(again["role_level"]),
            str(again["attack_paths"]),
        )
        assert _stated(r"read (\d+) of the \d+ a second time and agreed on all (\d+)\.") == (
            str(again["second_look"]["read"]),
            str(again["second_look"]["agreed"]),
        )
        assert _stated(
            r"read (\d+) findings whose wording had changed.*?all (\d+) kept labels"
        ) == (
            str(again["wording_check"]["read"]),
            str(again["wording_check"]["agreed"]),
        )
        assert _stated(r"totals of the second scan are (\d+) findings of all rules") == (
            str(second["all_rules_findings"]),
        )
        assert _stated(r"of which (\d+) are attack paths and (\d+) are notes") == (
            str(second["families"]["attack_paths"]["findings"]),
            str(second["not_evaluable_notes"]),
        )
        assert _stated(r"Outside the four families.*?are (\d+) notes that a role") == (
            str(second["not_evaluable_notes"]),
        )

    def test_the_sentences_between_the_scans(self) -> None:
        between = _results()["between_scans"]
        assert _stated(r"(\d+) findings became (\d+)\.") == (
            str(between["first"]),
            str(between["second"]),
        )
        gone = between["gone"]
        assert _stated(r"(\d+) are gone \((\d+) attack paths and (\d+) wildcard grants\)") == (
            str(gone["total"]),
            str(gone["attack_paths"]),
            str(gone["unscoped"]),
        )
        kept = between["kept_label"]
        assert _stated(
            r"(\d+) kept their label: (\d+) were unchanged, (\d+) differed in the fixed wording"
            r".*?and (\d+) in sentences of the capability catalog"
        ) == (
            str(kept["total"]),
            str(kept["unchanged"]),
            str(kept["description_wording"]),
            str(kept["catalog_sentences"]),
        )
        again = between["labelled_again"]
        assert _stated(
            r"(\d+) were labelled again and all came out true: (\d+) that had been false "
            r"\((\d+) wildcard grants and (\d+) attack path\) and (\d+) that had been true"
        ) == (
            str(again["total"]),
            str(again["was_false"]),
            str(again["was_false_unscoped"]),
            str(again["was_false_attack_paths"]),
            str(again["was_true"]),
        )

    def test_the_sentences_about_what_the_figures_do_not_show(self) -> None:
        data = _results()
        first = data["first_scan"]["families"]
        second = data["second_scan"]["families"]
        assert _stated(
            r"The attack paths come from (\d+) repositories \((\d+) in the second scan\)"
        ) == (
            str(first["attack_paths"]["repositories"]),
            str(second["attack_paths"]["repositories"]),
        )
        assert _stated(
            r"is the first one: (\d\.\d{3}) for attack paths and (\d\.\d{3}) for wildcard grants"
        ) == (_ratio(first["attack_paths"]["precision"]), _ratio(first["unscoped"]["precision"]))

    def test_the_interval_of_a_family_is_the_bootstrap_alone(self) -> None:
        text = PAGE.read_text(encoding="utf-8")
        sentence = (
            "The interval of a family is the cluster bootstrap over repositories alone, "
            "which is what `corpus/agentcore/LABELLING.md` gives a stratum drawn whole."
        )
        assert sentence in text.splitlines()
        assert "Wilson" not in text

    def test_the_interval_reported_is_not_a_span_of_wilson_and_the_bootstrap(self) -> None:
        """Why the page may not say that the interval "spans" a Wilson interval.

        Every finding of the first scan was labelled, so the reported interval of the
        wildcard-grant family is the bootstrap alone: its lower end lies above the lower
        end of the Wilson interval of the same counts, which a span of the two would cover.
        """
        label = load_corpus_script("corpus_label")
        family = _results()["first_scan"]["families"]["unscoped"]
        wilson_low, wilson_high = label.wilson_interval(
            family["true"], family["true"] + family["false"]
        )
        low, high = family["interval"]

        assert wilson_low < low
        assert not (low <= wilson_low and wilson_high <= high)
        assert round(wilson_low, 3) == 0.899
        assert low == 0.917

    def test_the_sentences_of_the_later_scans(self) -> None:
        data = _results()
        second = data["second_scan"]
        first_later, last_later = data["later_scans"]
        assert _stated(
            r"The scan was repeated twice after later changes to how the analysis decides "
            r"whether a target is the agent's own: with the scanner at commit `(\w+)` on "
            r"(\S+), and at commit `(\w+)` on (\S+)\."
        ) == (
            first_later["commit"],
            first_later["date"],
            last_later["commit"],
            last_later["date"],
        )
        assert len(data["later_scans"]) == 2
        assert _stated(
            r"Both gave the same (\d+) findings as the second scan, none gone and none new\."
        ) == (str(second["findings"]),)
        assert first_later["findings"] == last_later["findings"] == second["findings"]
        assert _stated(
            r"labelled again, (\d+) and then (\d+), each by two readers working blind, and all "
            r"came out true, so the counts of the table of the second scan hold for both\."
        ) == (
            str(first_later["labelled_again"]["attack_paths"]),
            str(last_later["labelled_again"]["attack_paths"]),
        )
        assert _stated(
            r"What moved in the counts is the certainty of the attack paths: "
            r"(\d+) of the (\d+) were definite in the second scan, "
            r"(\d+) at `\w+` and (\d+) at `\w+`\."
        ) == (
            str(second["definite_attack_paths"]),
            str(second["families"]["attack_paths"]["findings"]),
            str(first_later["definite_attack_paths"]),
            str(last_later["definite_attack_paths"]),
        )
        assert _stated(
            r"Each of the (\d+) that became conditional rests on a value of the agent that the "
            r"input does not state, a value imported from another stack or an attribute of a "
            r"custom resource, which could be the name of the target, so whether the target is "
            r"the agent's own is left open\."
        ) == (str(first_later["became_conditional"] + last_later["became_conditional"]),)

    def test_the_page_gives_no_precision_for_the_second_scan(self) -> None:
        second = _subsection("The second scan")
        header = next(line for line in second.splitlines() if line.startswith("| Rule family"))
        assert "Precision" not in header
        assert "interval" not in header
        assert "interval" not in second.split("Between the two scans")[0]

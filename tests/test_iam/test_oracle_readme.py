"""The counts in the README of the IAM oracle corpus equal what the two JSON files hold.

The README says how many cases the corpus holds, in which runs of the recorder they were
recorded, and how many requests AWS evaluated and how many it refused. Every figure is
read from the sentence that states it and compared with ``cases.json`` and
``recorded.json`` beside it, so a recording that grows without the README, or a figure
that is edited by hand, fails here. A sentence that is reworded fails too, so a figure
cannot drop out of the check unnoticed. The case count of the changelog entry is held to
the same data, and so are the rows of the ``EXCEPTIONS`` table that the README and the
changelog count, and the SHA-256 of the recorder as it is in the tree.

The dates and the commit ids in the README cannot be checked here, because that needs the
git history and a CI checkout may not have it; they are checked by hand when they are written.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from tests.test_iam.test_oracle import EXCEPTIONS

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "tests" / "fixtures" / "iam_oracle"
README = CORPUS / "README.md"
CHANGELOG = ROOT / "CHANGELOG.md"
RECORDER = ROOT / "scripts" / "record_iam_oracle.py"

# The runs of the recorder, in the order of the cases, and the first id prefixes of the
# later ones. The README names each batch by its size
FIRST_RUN = 880
SECOND_RUN = 240
THIRD_RUN = 27
WORDS = {
    "two": 2,
    "three": 3,
    "four": 4,
    "six": 6,
    "nine": 9,
    "Eleven": 11,
    "Twelve": 12,
    "Fifteen": 15,
    "Twenty-five": 25,
}
# The two rows of EXCEPTIONS that are a limit of the evaluator, not of the simulator
EVALUATOR_LIMITS = ("variable-star-2012-special", "variable-question-2012-special")


def _number(text: str) -> int:
    """A count as the README writes it: digits with or without a thousands comma."""
    return int(text.replace(",", ""))


def _stated(pattern: str, text: str) -> tuple[str, ...]:
    """The groups of ``pattern`` in ``text``; fails unless it matches exactly once."""
    found = re.findall(pattern, text)
    assert len(found) == 1, f"no sentence for {pattern!r} in the README, or more than one"
    one = found[0]
    return (one,) if isinstance(one, str) else tuple(one)


def _outcomes() -> list[tuple[str, str]]:
    """The id and outcome of every recorded case, in the order of ``cases.json``."""
    cases = json.loads((CORPUS / "cases.json").read_text(encoding="utf-8"))["cases"]
    results = json.loads((CORPUS / "recorded.json").read_text(encoding="utf-8"))["results"]
    outcome = {row["id"]: row["outcome"] for row in results}
    assert len(outcome) == len(results), "a case is recorded twice"
    assert set(outcome) == {case["id"] for case in cases}, "cases.json and recorded.json differ"
    return [(case["id"], outcome[case["id"]]) for case in cases]


def _count(rows: list[tuple[str, str]]) -> tuple[int, int, int]:
    """Cases, evaluated and refused among ``rows``."""
    evaluated = sum(1 for _, outcome in rows if outcome == "evaluated")
    refused = sum(1 for _, outcome in rows if outcome == "rejected")
    assert evaluated + refused == len(rows), "an outcome that is neither evaluated nor rejected"
    return len(rows), evaluated, refused


def test_the_total_is_what_the_files_hold() -> None:
    text = README.read_text(encoding="utf-8")
    total, evaluated, refused = _stated(
        r"The recording holds ([\d,]+) cases, made in three runs of the recorder in the "
        r"order of the cases: ([\d,]+) requests were evaluated and ([\d,]+) were refused\.",
        text,
    )
    assert (_number(total), _number(evaluated), _number(refused)) == _count(_outcomes())


def test_each_run_of_the_recorder_is_what_the_files_hold() -> None:
    text = README.read_text(encoding="utf-8")
    rows = _outcomes()
    first = _stated(
        r"The first (\d+) cases were recorded on (\d{4}-\d\d-\d\d): (\d+) requests were "
        r"evaluated and (\d+) were refused\.",
        text,
    )
    second = _stated(
        r"The (\d+) cases after them were added and recorded on (\d{4}-\d\d-\d\d), when "
        r"the evaluator began to evaluate a permissions boundary: all (\d+) were evaluated;",
        text,
    )
    third = _stated(
        r"The (\d+) cases after those were added and recorded on (\d{4}-\d\d-\d\d), when "
        r".*?: (\d+) requests were evaluated and (\d+) were refused\.",
        text,
    )
    runs = [
        rows[:FIRST_RUN],
        rows[FIRST_RUN : FIRST_RUN + SECOND_RUN],
        rows[FIRST_RUN + SECOND_RUN :],
    ]
    assert [int(first[0]), int(second[0]), int(third[0])] == [len(run) for run in runs]
    assert (int(first[2]), int(first[3])) == _count(runs[0])[1:]
    assert (int(second[2]), 0) == _count(runs[1])[1:]
    assert (int(third[2]), int(third[3])) == _count(runs[2])[1:]
    # The ids tell the runs apart, so a case that moves between runs is noticed
    assert not any(id_.startswith(("bounded-", "generated-bounded-")) for id_, _ in runs[0])
    assert all(id_.startswith(("bounded-", "generated-bounded-")) for id_, _ in runs[1])
    assert all(id_.startswith(("nowhere-", "secure-transport-")) for id_, _ in runs[2])
    # The later runs together are the cases after the first, as the script section says
    assert _number(_stated(r"The (\d+) cases after them were recorded on", text)[0]) == len(
        runs[1] + runs[2]
    )


def test_the_third_run_is_split_as_the_data_splits_it() -> None:
    text = README.read_text(encoding="utf-8")
    third = _outcomes()[FIRST_RUN + SECOND_RUN :]
    nowhere = [row for row in third if row[0].startswith("nowhere-")]
    secure = [row for row in third if row[0].startswith("secure-transport-")]
    (twelve, of_the) = _stated(r"(\w+) of the (\d+) have ids that begin with `nowhere-`", text)
    assert WORDS[twelve] == len(nowhere)
    assert int(of_the) == len(third)
    (fifteen,) = _stated(r"(\w+) begin with `secure-transport-`", text)
    assert WORDS[fifteen] == len(secure)
    (refused,) = _stated(r"AWS refused the (\w+) whose policy has", text)
    assert {"five": 5}[refused] == _count(nowhere)[2] == _count(third)[2]
    _stated(r"All fifteen were evaluated\.", text)
    assert _count(secure)[2] == 0


def test_the_recorded_on_field_is_the_one_the_readme_gives() -> None:
    text = README.read_text(encoding="utf-8")
    (date,) = _stated(r"holds the date of the last run in UTC, (\d{4}-\d\d-\d\d),", text)
    recorded = json.loads((CORPUS / "recorded.json").read_text(encoding="utf-8"))
    assert recorded["recorded_on"] == date


def test_the_changelog_states_the_same_total() -> None:
    (total,) = _stated(
        r"held to ([\d,]+) cases recorded from the IAM policy simulator",
        CHANGELOG.read_text(encoding="utf-8"),
    )
    assert _number(total) == len(_outcomes())


def _rows(*, containing: str = "", beginning: str = "") -> int:
    """How many rows of ``EXCEPTIONS`` have an id with this part, or this beginning."""
    return sum(1 for id_ in EXCEPTIONS if containing in id_ and id_.startswith(beginning))


def test_the_changelog_counts_the_exceptions_as_the_table_holds_them() -> None:
    (cases, careful, limit) = _stated(
        r"with (\d+) documented cases in which it does not call definite what the simulator "
        r"allows, (\d+) where the simulator is not the last word and (\d+) that are a limit "
        r"of the evaluator\.",
        CHANGELOG.read_text(encoding="utf-8"),
    )
    assert int(cases) == len(EXCEPTIONS)
    assert int(limit) == len(EVALUATOR_LIMITS) == sum(id_ in EXCEPTIONS for id_ in EVALUATOR_LIMITS)
    assert int(careful) == len(EXCEPTIONS) - int(limit)


def test_the_changelog_counts_the_runs_of_the_recorder() -> None:
    (runs,) = _stated(
        r"recorded in (\w+) runs with `scripts/record_iam_oracle\.py`",
        CHANGELOG.read_text(encoding="utf-8"),
    )
    assert WORDS[runs] == len([FIRST_RUN, SECOND_RUN, THIRD_RUN])
    assert FIRST_RUN + SECOND_RUN + THIRD_RUN == len(_outcomes())


def test_the_readme_counts_the_rows_of_the_exceptions_table() -> None:
    text = README.read_text(encoding="utf-8")
    (rows,) = _stated(r"The table has (\d+) rows", text)
    assert int(rows) == len(EXCEPTIONS)
    (bounded,) = _stated(r"(\w+) of them, whose case ids begin with `bounded-`", text)
    assert WORDS[bounded] == _rows(beginning="bounded-")
    careful, of_the, limit = _stated(
        r"(\S+) of the (\d+) rows are places where the simulator is not the last word, and "
        r"(\w+) are a limit of the evaluator",
        text,
    )
    assert int(of_the) == len(EXCEPTIONS)
    assert WORDS[careful] == len(EXCEPTIONS) - len(EVALUATOR_LIMITS)
    assert WORDS[limit] == len(EVALUATOR_LIMITS)


def test_each_row_count_in_the_section_on_the_simulator_is_what_the_table_holds() -> None:
    text = README.read_text(encoding="utf-8")
    # NotResource: the rows of the recorded cases, and the same patterns inside a boundary
    plain, bounded = _stated(
        r"which takes (\w+) rows of `EXCEPTIONS` for recorded cases and (\w+) more for the "
        r"same patterns inside a permissions boundary",
        text,
    )
    assert WORDS[plain] == _rows(containing="not-resource", beginning="not-resource")
    assert WORDS[bounded] == _rows(beginning="bounded-not-resource")
    (principal,) = _stated(r"never certain, which takes (\w+) rows of `EXCEPTIONS`\.", text)
    assert WORDS[principal] == _rows(containing="not-principal")
    recorded, predicting = _stated(
        r"which takes (\w+) rows of `EXCEPTIONS` for recorded cases and (\w+) of the rows that "
        r"predict",
        text,
    )
    assert WORDS[recorded] == _rows(containing="-boundary-shut-")
    assert WORDS[predicting] == _rows(beginning="bounded-resource-policy")
    # Every row belongs to one of the kinds above, to the evaluator limit, or to nothing else
    assert len(EXCEPTIONS) == (
        _rows(containing="not-resource")
        + _rows(containing="not-principal")
        + _rows(containing="-boundary-shut-")
        + _rows(beginning="bounded-resource-policy")
        + len(EVALUATOR_LIMITS)
    )
    named = _stated(
        r"The two rows of `EXCEPTIONS` for `([\w-]+)` and `([\w-]+)` are a limit of the "
        r"evaluator",
        text,
    )
    assert named == EVALUATOR_LIMITS


def test_the_recorder_sha256_in_the_readme_is_that_of_the_script_in_the_tree() -> None:
    # A checkout is LF on every platform (`* text=auto eol=lf` in .gitattributes, and CI runs
    # Windows), so the CRLF replacement only keeps a copy made outside git, such as an unpacked
    # archive on Windows, from giving another value
    script = RECORDER.read_bytes().replace(b"\r\n", b"\n")
    (shown,) = _stated(
        r"the last commit that changed it: its SHA-256 is `([0-9a-f]{64})`",
        README.read_text("utf-8"),
    )
    assert shown == hashlib.sha256(script).hexdigest()

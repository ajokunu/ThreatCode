"""The index of names with unknown parts only narrows which names are compared.

Review R of ACCESS-8, finding 1: ``access.StatedNames`` indexed the names with unknown
parts by the known text they start and end with, so names with nothing known at either
end (``${AWS::StackName}-<x>-${Env}``) all fell into one bucket and every value was
compared with every one of them. Each name is now filed under a known piece of it
(``access.OpenNames``), and a value is compared only with the names whose piece it
holds. ``iam.texts_equal`` still decides; these tests show that every answer is the one
of comparing the value with every name: over generated names and values, at the two
length caps, and for whole scans with the index switched off.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.test_agentcore.test_access_findings import template
from tests.test_agentcore.test_access_own_literal import named_memory
from tests.test_agentcore.test_access_own_scaling import agents, shared_ends
from tests.test_agentcore.test_access_own_unknown_names import two_memories
from tests.test_agentcore.test_normalize_support import FIXTURES, NAMES
from threatcode.agentcore import access
from threatcode.agentcore.access import OpenNames, StatedNames
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam.match import MatchLimitError, Tri, texts_equal
from threatcode.iam.policy import MAX_PATTERN_LENGTH, Known, PolicyValue, Unresolved
from threatcode.ir.graph import InfraGraph
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

# Characters that mean something somewhere else (a wildcard, a colon, a variable), so
# that a filter that read any of them as more than itself would show
ALPHABET = "ab-:*?${}"


def every_name(names: OpenNames, text: str) -> bool:
    """The answer of comparing ``text`` with every name, as the index must give it."""
    for form in names.every_name:
        try:
            if texts_equal(form, text) is not Tri.NO:
                return True
        except MatchLimitError:
            return True
    return False


def index_off(names: OpenNames, text: str) -> list[PolicyValue]:
    """``OpenNames.candidates`` with the index switched off: every name."""
    return list(names.every_name)


# -- Generated names and values -----------------------------------------------------------------

known = st.text(ALPHABET, min_size=1, max_size=4).map(Known)
unresolved = st.builds(
    Unresolved,
    ref=st.sampled_from(["", "P", "Q", "AWS::StackName"]),
    colons=st.sampled_from([None, 0, 1]),
    literal=st.booleans(),
)
forms = (
    st.lists(st.one_of(known, unresolved), min_size=1, max_size=6)
    .map(lambda segments: PolicyValue(tuple(segments)))
    .filter(lambda form: any(isinstance(part, Known) for part in form.segments))
)


@st.composite
def value_for(draw: st.DrawFn, form: PolicyValue) -> str:
    """A value made from ``form``: its unknown parts filled, the same reference alike or
    not, and then perhaps changed by a character, so that values that match, values that
    almost do and values that do not are all drawn."""
    fills: dict[str, str] = {}
    parts: list[str] = []
    for segment in form.segments:
        if isinstance(segment, Known):
            parts.append(segment.text)
            continue
        fill = draw(st.text(ALPHABET, max_size=3))
        if segment.ref and draw(st.booleans()):
            fill = fills.setdefault(segment.ref, fill)
        parts.append(fill)
    text = "".join(parts)
    change = draw(st.sampled_from(["none", "insert", "delete", "replace"]))
    if change != "none" and (text or change == "insert"):
        at = draw(st.integers(0, len(text) - (0 if change == "insert" else 1)))
        char = draw(st.sampled_from(ALPHABET))
        if change == "insert":
            text = text[:at] + char + text[at:]
        elif change == "delete":
            text = text[:at] + text[at + 1 :]
        else:
            text = text[:at] + char + text[at + 1 :]
    return text


@st.composite
def names_and_values(draw: st.DrawFn) -> tuple[list[PolicyValue], list[str]]:
    names = draw(st.lists(forms, min_size=1, max_size=6))
    values = [draw(value_for(draw(st.sampled_from(names)))) for _ in range(4)]
    values += draw(st.lists(st.text(ALPHABET, max_size=8), max_size=2))
    return names, values


class TestTheIndexGivesTheAnswerOfEveryName:
    @settings(max_examples=400, deadline=None)
    @given(names_and_values())
    def test_over_generated_names_and_values(
        self, drawn: tuple[list[PolicyValue], list[str]]
    ) -> None:
        names, values = drawn
        indexed = OpenNames()
        for form in names:
            indexed.add(form)

        for text in values:
            assert indexed.could_be(text) is every_name(indexed, text), (names, text)

    @settings(max_examples=200, deadline=None)
    @given(names_and_values())
    def test_every_candidate_left_out_is_proven_not_to_be_the_value(
        self, drawn: tuple[list[PolicyValue], list[str]]
    ) -> None:
        names, values = drawn
        indexed = OpenNames()
        for form in names:
            indexed.add(form)

        for text in values:
            kept = indexed.candidates(text)
            for form in indexed.every_name:
                if form not in kept:
                    assert texts_equal(form, text) is Tri.NO, (form, text)

    def test_a_value_that_holds_the_piece_twice_compares_the_name_once(self) -> None:
        indexed = OpenNames()
        form = PolicyValue((Unresolved(ref="P"), Known("-m1-"), Unresolved(ref="Q")))
        indexed.add(form)

        assert indexed.candidates("x-m1-y-m1-z") == [form]

    def test_the_longest_known_segment_is_the_piece(self) -> None:
        # Nothing is known at either end; "-" is in every value of the agents, "_a0001"
        # only in that agent's
        indexed = OpenNames()
        stack = Unresolved(ref="AWS::StackName", colons=0, literal=True)
        form = PolicyValue((stack, Known("-"), stack, Known("_a0001"), Unresolved(ref="Env")))
        indexed.add(form)

        assert indexed.candidates("notes-x_a0002") == []
        assert indexed.candidates("notes-x_a0001") == [form]


# -- The two length caps ------------------------------------------------------------------------


class TestTheCaps:
    def test_a_name_over_the_cap_could_be_any_name(self) -> None:
        indexed = OpenNames()
        indexed.add(PolicyValue((Known("q" * MAX_PATTERN_LENGTH), Unresolved(ref="P"))))

        assert indexed.could_be("amz") is every_name(indexed, "amz") is True

    def test_a_value_over_the_cap_could_be_a_name_of_a_kind_that_has_one(self) -> None:
        indexed = OpenNames()
        indexed.add(PolicyValue((Known("q"), Unresolved(ref="P"))))
        long = "z" * (MAX_PATTERN_LENGTH + 1)

        assert indexed.could_be(long) is every_name(indexed, long) is True

    def test_a_value_over_the_cap_is_no_name_of_a_kind_without_one(self) -> None:
        assert OpenNames().could_be("z" * (MAX_PATTERN_LENGTH + 1)) is False

    def test_a_name_at_the_cap_is_still_compared(self) -> None:
        indexed = OpenNames()
        indexed.add(PolicyValue((Known("q" * (MAX_PATTERN_LENGTH - 1)), Unresolved(ref="P"))))

        assert indexed.could_be("amz") is every_name(indexed, "amz") is False


# -- Whole scans with the index switched off ----------------------------------------------------


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def report_of(engine: HybridEngine, data: dict[str, Any], *, plan: bool = False) -> str:
    parser = TerraformPlanParser() if plan else CloudFormationParser()
    graph = InfraGraph.from_parsed(parser.parse(data))
    report = engine.analyze(graph, input_file="input.json").to_dict()
    report.pop("timestamp")
    return json.dumps(report, sort_keys=True)


def inputs() -> Iterator[Any]:
    for name in NAMES:
        for form, plan in (("template.json", False), ("plan.json", True)):
            data = json.loads((FIXTURES / name / form).read_text(encoding="utf-8"))
            yield pytest.param(data, plan, id=f"{name}-{form}")
    shapes: dict[str, object] = {
        "sub-both-ends": {"Fn::Sub": "concierge${MemoryName}notes"},
        "sub-middle": {"Fn::Sub": "${AWS::StackName}ierge_no${MemoryName}"},
        "sub-other-ends": {"Fn::Sub": "x${MemoryName}notes"},
        "ref": {"Ref": "MemoryName"},
        "choice": {"Fn::If": ["Wide", "concierge_notes", {"Fn::Sub": "q${MemoryName}"}]},
        "no-value": {"Fn::If": ["Wide", "archive", {"Ref": "AWS::NoValue"}]},
    }
    for shape, name in shapes.items():
        yield pytest.param(two_memories(name), False, id=f"second-memory-{shape}")
    yield pytest.param(agents(6, partly_known=True), False, id="agents-partly-known")
    yield pytest.param(shared_ends(6), False, id="agents-shared-ends")
    yield pytest.param(shared_ends(6, sharing=True), False, id="agents-sharing-a-piece")


class TestTheIndexSwitchedOff:
    @pytest.mark.parametrize(("data", "plan"), list(inputs()))
    def test_every_scan_is_the_same(
        self,
        engine: HybridEngine,
        monkeypatch: pytest.MonkeyPatch,
        data: dict[str, Any],
        plan: bool,
    ) -> None:
        indexed = report_of(engine, data, plan=plan)
        monkeypatch.setattr(OpenNames, "candidates", index_off)
        everything = report_of(engine, data, plan=plan)

        assert indexed == everything

    def test_switched_off_every_name_is_compared(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # The control: the switch does what it says, so the scans above compare something
        calls = {"compared": 0}

        def counting(*args: Any, **kwargs: Any) -> Tri:
            calls["compared"] += 1
            return texts_equal(*args, **kwargs)

        resources: dict[str, Any] = {"Notes": named_memory("notes-m1-x")}
        for index in range(5):
            other = named_memory("placeholder")
            other["Properties"]["Name"] = {"Fn::Sub": f"${{AWS::StackName}}-k{index}-${{Env}}"}
            resources[f"Other{index}"] = other
        data = template(**resources)
        data["Parameters"] = {"Env": {"Type": "String"}}
        names = StatedNames(InfraGraph.from_parsed(CloudFormationParser().parse(data)))
        monkeypatch.setattr(access, "texts_equal", counting)
        monkeypatch.setattr(OpenNames, "candidates", index_off)

        assert names.named("notes-m1-x") == ("Notes",)
        assert calls["compared"] == 5


class TestWhatTheIndexHolds:
    def test_a_name_without_known_text_is_added_as_any_name(self) -> None:
        with pytest.raises(ValueError, match="add_anything"):
            OpenNames().add(PolicyValue((Unresolved(ref="P"),)))

    def test_any_name_could_be_every_value(self) -> None:
        indexed = OpenNames()
        indexed.add_anything()

        assert indexed.could_be("") is indexed.could_be("amz") is True


class TestWhereTheMatcherGivesUp:
    """The one answer that is not that of comparing with every name: where
    ``texts_equal`` runs out of steps on a name whose filed piece the value does not hold,
    the absent piece proves the name is not the value (``OpenNames``)."""

    def form(self) -> PolicyValue:
        parameter = Unresolved(ref="P")
        segments: list[Known | Unresolved] = []
        for _ in range(100):
            segments += [parameter, Known("a")]
        return PolicyValue((*segments, parameter, Known("zzzz"), parameter))

    def test_the_absent_piece_decides(self) -> None:
        indexed = OpenNames()
        indexed.add(self.form())
        text = "a" * 500

        with pytest.raises(MatchLimitError):
            texts_equal(self.form(), text)
        assert every_name(indexed, text) is True
        assert indexed.could_be(text) is False

    def test_with_the_piece_the_matcher_still_decides(self) -> None:
        indexed = OpenNames()
        indexed.add(self.form())
        text = "a" * 500 + "zzzz"

        assert indexed.candidates(text) == [self.form()]
        assert indexed.could_be(text) is every_name(indexed, text) is True

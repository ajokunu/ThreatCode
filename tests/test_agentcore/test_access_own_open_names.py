"""The index of names with unknown parts only narrows which names are compared.

Review R of ACCESS-8, finding 1: ``access.StatedNames`` indexed the names with unknown
parts by the known text they start and end with, so names with nothing known at either
end (``${AWS::StackName}-<x>-${Env}``) all fell into one bucket and every value was
compared with every one of them. Each name is now filed under a known piece of it
(``access.OpenNames``), and a value is compared only with the names whose piece it
holds. ``access.name_could_be`` still decides; these tests show that every answer is
the one of comparing the value with every name: over generated names and values, at the
two length caps, and for whole scans with the index switched off.

Stream ACCESS-10A made a name over the length cap one that could be any value, and a
value over the cap one that could be any name of its kind; review S showed the first
adding a path finding to an agent's own memory (stream ACCESS-11, item 11-3). Past the
cap a name is now compared as within it (``access._could_spell``): the comparison is
shown to give the answers of ``texts_equal`` within the cap, and over it the answers
that padding names and values with text no name holds keeps from changing.

Review 14, item 14-2: finding the candidates slid one window per distinct piece length
over the value, so a value of 1 MB and a few dozen names stalled a scan for minutes. A
value over the cap now names no resource (``access_adapters.can_name_a_resource``,
``StatedNames.named``, ``StatedNames.pulled``) and slides no window in the index, and a
name is filed under at most ``access.FILED_PIECE_LENGTH`` characters of its longest
known piece; the answers within the cap stay those of comparing with every name, here
for names with pieces longer than that as well.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_access_findings import repository, template
from tests.test_agentcore.test_access_own_literal import (
    PULL_ANY,
    READ,
    agent,
    named_memory,
    path_targets,
)
from tests.test_agentcore.test_access_own_literal import scan as scan_input
from tests.test_agentcore.test_access_own_scaling import agents, shared_ends
from tests.test_agentcore.test_access_own_unknown_names import two_memories
from tests.test_agentcore.test_normalize_support import FIXTURES, NAMES
from threatcode.agentcore import access, access_adapters
from threatcode.agentcore.access import (
    FILED_PIECE_LENGTH,
    OpenNames,
    StatedNames,
    _could_spell,
    name_could_be,
)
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
    return any(name_could_be(form, text) for form in names.every_name)


def matched(form: PolicyValue, text: str) -> bool:
    """``texts_equal`` of a name and a value within the cap, a step limit a match."""
    try:
        return texts_equal(form, text) is not Tri.NO
    except MatchLimitError:
        return True


def count_windows(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Count the windows ``OpenNames.candidates`` slides over values, from now on."""
    windows = [0]
    pieces = access._pieces

    def counting(text: str, length: int) -> dict[str, None]:
        windows[0] += len(text) - length + 1
        return pieces(text, length)

    monkeypatch.setattr(access, "_pieces", counting)
    return windows


def index_off(names: OpenNames, text: str) -> list[tuple[PolicyValue, str]]:
    """``OpenNames.owned_candidates`` with the index switched off: every name."""
    return list(names.every_owned_name)


# -- Generated names and values -----------------------------------------------------------------

known = st.text(ALPHABET, min_size=1, max_size=4).map(Known)
# Known text longer than the part of a piece a name is filed under
long_known = st.text(
    ALPHABET, min_size=FILED_PIECE_LENGTH - 2, max_size=FILED_PIECE_LENGTH + 6
).map(Known)
unresolved = st.builds(
    Unresolved,
    ref=st.sampled_from(["", "P", "Q", "AWS::StackName"]),
    colons=st.sampled_from([None, 0, 1]),
    literal=st.booleans(),
)


def forms_of(known_text: st.SearchStrategy[Known]) -> st.SearchStrategy[PolicyValue]:
    return (
        st.lists(st.one_of(known_text, unresolved), min_size=1, max_size=6)
        .map(lambda segments: PolicyValue(tuple(segments)))
        .filter(lambda form: any(isinstance(part, Known) for part in form.segments))
    )


forms = forms_of(known)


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
def names_and_values(
    draw: st.DrawFn, of: st.SearchStrategy[PolicyValue] = forms
) -> tuple[list[PolicyValue], list[str]]:
    names = draw(st.lists(of, min_size=1, max_size=6))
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

    @settings(max_examples=300, deadline=None)
    @given(names_and_values(forms_of(st.one_of(known, long_known))))
    def test_over_names_with_pieces_longer_than_the_filed_part(
        self, drawn: tuple[list[PolicyValue], list[str]]
    ) -> None:
        names, values = drawn
        indexed = OpenNames()
        for form in names:
            indexed.add(form)

        for text in values:
            assert indexed.could_be(text) is every_name(indexed, text), (names, text)
            kept = indexed.candidates(text)
            for form in indexed.every_name:
                if form not in kept:
                    assert texts_equal(form, text) is Tri.NO, (form, text)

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


# -- Past the length cap ------------------------------------------------------------------------

# Text that no generated name or value holds, longer than the cap
PAD = "#" * (MAX_PATTERN_LENGTH + 1)


def padded(form: PolicyValue, front: bool, back: bool) -> PolicyValue:
    return PolicyValue(
        ((Known(PAD),) if front else ()) + form.segments + ((Known(PAD),) if back else ())
    )


def padded_truth(form: PolicyValue, text: str, ends: tuple[bool, bool, bool, bool]) -> bool:
    """Whether ``form`` padded as ``ends`` says could be ``text`` padded as it says.

    ``ends`` is: the name has the pad in front, at the back, the value in front, at the
    back. No known character of a name or a value is ``#``, so a pad of the name matches
    only a pad of the value, and a pad of the value only a pad of the name or an unknown
    part, which takes any text that holds no colon: what is left to compare is the
    unpadded name and value, within the cap.
    """
    name_front, name_back, value_front, value_back = ends
    segments = form.segments
    for name_pad, value_pad, end in ((name_front, value_front, 0), (name_back, value_back, -1)):
        if name_pad != value_pad and (name_pad or isinstance(segments[end], Known)):
            return False
    return matched(form, text)


@st.composite
def padded_names_and_values(
    draw: st.DrawFn,
) -> tuple[list[tuple[PolicyValue, bool, bool]], list[tuple[str, bool, bool]]]:
    names, values = draw(names_and_values())
    return (
        [(form, draw(st.booleans()), draw(st.booleans())) for form in names],
        [(text, draw(st.booleans()), draw(st.booleans())) for text in values],
    )


class TestPastTheCap:
    @settings(max_examples=400, deadline=None)
    @given(names_and_values())
    def test_the_comparison_gives_the_answers_of_the_matcher_within_the_cap(
        self, drawn: tuple[list[PolicyValue], list[str]]
    ) -> None:
        names, values = drawn
        for form in names:
            for text in values:
                assert _could_spell(form, text) is matched(form, text), (form, text)

    @settings(max_examples=300, deadline=None)
    @given(padded_names_and_values())
    def test_over_generated_names_and_values_padded_past_the_cap(
        self,
        drawn: tuple[list[tuple[PolicyValue, bool, bool]], list[tuple[str, bool, bool]]],
    ) -> None:
        names, values = drawn
        indexed = OpenNames()
        for form, front, back in names:
            indexed.add(padded(form, front, back))

        for text, front, back in values:
            value = (PAD if front else "") + text + (PAD if back else "")
            expected = any(
                padded_truth(form, text, (name_front, name_back, front, back))
                for form, name_front, name_back in names
            )
            assert indexed.could_be(value) is every_name(indexed, value) is expected, (
                names,
                value[:40],
            )

    def test_known_text_out_of_order_is_no_match_at_any_length(self) -> None:
        form = PolicyValue(tuple(part for _ in range(30) for part in (Unresolved(), Known("a"))))

        assert _could_spell(form, "a" * (MAX_PATTERN_LENGTH * 2) + "b") is False
        assert _could_spell(form, "b" * (MAX_PATTERN_LENGTH * 2)) is False
        assert _could_spell(form, "b" + "a" * (MAX_PATTERN_LENGTH * 2)) is True

    def test_a_comparison_past_its_steps_is_a_match(self) -> None:
        """The one residual: every known segment occurs in order, a part that holds no
        colon decides, and the comparison runs out of steps. The true answer here is no
        (the last part would have to hold the colon); past the limit it is a match, as
        the matcher's is within the cap."""
        no_colon = Unresolved(ref="AWS::StackName", colons=0, literal=True)
        parts = [part for _ in range(30) for part in (no_colon, Known("a"))]
        form = PolicyValue((*parts, no_colon, Known("z")))
        text = "a" * (MAX_PATTERN_LENGTH * 2) + ":z"

        assert _could_spell(form, text) is True
        assert _could_spell(form, "a" * 100 + ":z") is False


# -- The two length caps ------------------------------------------------------------------------


class TestTheCaps:
    def test_a_name_over_the_cap_is_compared(self) -> None:
        indexed = OpenNames()
        indexed.add(PolicyValue((Known("q" * MAX_PATTERN_LENGTH), Unresolved(ref="P"))))

        assert indexed.could_be("amz") is every_name(indexed, "amz") is False
        long = "q" * MAX_PATTERN_LENGTH + "amz"
        assert indexed.could_be(long) is every_name(indexed, long) is True

    def test_a_value_over_the_cap_is_compared(self) -> None:
        indexed = OpenNames()
        indexed.add(PolicyValue((Known("q"), Unresolved(ref="P"))))
        long = "z" * (MAX_PATTERN_LENGTH + 1)

        assert indexed.could_be(long) is every_name(indexed, long) is False
        assert indexed.could_be("q" + long) is every_name(indexed, "q" + long) is True

    def test_a_part_that_holds_no_colon_holds_none_past_the_cap(self) -> None:
        indexed = OpenNames()
        stack = Unresolved(ref="AWS::StackName", colons=0, literal=True)
        indexed.add(PolicyValue((stack, Known("-notes"))))
        long = "s" * MAX_PATTERN_LENGTH

        assert indexed.could_be(long + "-notes") is True
        assert indexed.could_be(long + ":x-notes") is False

    def test_a_value_over_the_cap_is_no_name_of_a_kind_without_one(self) -> None:
        assert OpenNames().could_be("z" * (MAX_PATTERN_LENGTH + 1)) is False

    def test_a_value_of_a_megabyte_slides_no_window(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Review 14, item 14-2: it is compared with every name, as the matcher decides."""
        windows = count_windows(monkeypatch)
        indexed = OpenNames()
        names = [
            PolicyValue((Unresolved(ref="P"), Known("k" * length + "-"), Unresolved(ref="Q")))
            for length in range(1, 41)
        ]
        for form in names:
            indexed.add(form)
        megabyte = "a" * 1_000_000

        assert indexed.candidates(megabyte) == names
        assert indexed.could_be(megabyte) is every_name(indexed, megabyte) is False
        hit = megabyte + "k-"
        assert indexed.could_be(hit) is every_name(indexed, hit) is True
        assert windows == [0]

    def test_a_name_is_filed_under_at_most_the_first_characters_of_its_piece(self) -> None:
        indexed = OpenNames()
        piece = ("abcdefghijklmnopqrstuvwxyz" * 2)[:50]
        form = PolicyValue((Unresolved(ref="P"), Known(piece), Unresolved(ref="Q")))
        indexed.add(form)

        assert indexed.candidates("x" + piece[:FILED_PIECE_LENGTH] + "y") == [form]
        assert indexed.could_be("x" + piece[:FILED_PIECE_LENGTH] + "y") is False
        assert indexed.could_be("x" + piece + "y") is True
        assert indexed.candidates("x" + piece[1:] + "y") == []

    def test_a_name_at_the_cap_is_still_compared(self) -> None:
        indexed = OpenNames()
        indexed.add(PolicyValue((Known("q" * (MAX_PATTERN_LENGTH - 1)), Unresolved(ref="P"))))

        assert indexed.could_be("amz") is every_name(indexed, "amz") is False


class TestPastTheCapThroughTheEngine:
    """Review S's input: a second memory named by ``Fn::Sub`` of a literal over the cap
    and a parameter gave the agent a path to its own memory, which its environment names."""

    def test_a_second_name_over_the_cap_that_cannot_be_the_value(
        self, engine: HybridEngine
    ) -> None:
        data = two_memories({"Fn::Sub": "z" + "q" * MAX_PATTERN_LENGTH + "${MemoryName}"})

        assert "Notes" not in path_targets(scan_input(engine, data), "memory.read")

    @pytest.mark.parametrize("start", ["concierge_", "zoncierge_"])
    def test_a_value_over_the_cap_names_nothing_whatever_the_second_name(
        self, engine: HybridEngine, start: str
    ) -> None:
        """The agent's own memory has a name over the cap too, and so has the value: no
        AWS resource name is that long, so the value names nothing (review 14, item 14-2),
        where before only a second name that could be it kept the path."""
        data = two_memories({"Fn::Sub": start + "q" * MAX_PATTERN_LENGTH + "${MemoryName}"})
        long = "concierge_" + "q" * MAX_PATTERN_LENGTH + "notes"
        data["Resources"]["Notes"]["Properties"]["Name"] = long
        changed = 0
        for resource in data["Resources"].values():
            variables = resource.get("Properties", {}).get("EnvironmentVariables")
            if variables:
                variables["MEMORY_NAME"] = long
                changed += 1

        assert changed == 1
        assert "Notes" in path_targets(scan_input(engine, data), "memory.read")

    @pytest.mark.parametrize(
        ("value", "found"),
        [
            pytest.param("y" + "n" * MAX_PATTERN_LENGTH, True, id="over the cap"),
            pytest.param("y" + "n" * (MAX_PATTERN_LENGTH - 1), False, id="at the cap"),
            pytest.param(
                "x" + "n" * (MAX_PATTERN_LENGTH - 1), True, id="at the cap, another may be it"
            ),
        ],
    )
    def test_a_value_over_the_cap(self, engine: HybridEngine, value: str, found: bool) -> None:
        other = named_memory("placeholder")
        other["Properties"]["Name"] = {"Fn::Sub": "x${MemoryName}"}
        data = template(
            Notes=named_memory(value),
            Other=other,
            **agent("runtime", READ, environment={"MEMORY_NAME": value}),
        )
        data["Parameters"] = {"MemoryName": {"Type": "String", "Default": "archive"}}

        assert ("Notes" in path_targets(scan_input(engine, data), "memory.read")) is found

    @pytest.mark.parametrize(
        ("length", "pulled"),
        [
            pytest.param(MAX_PATTERN_LENGTH + 1, None, id="over the cap"),
            pytest.param(MAX_PATTERN_LENGTH, "Images", id="at the cap"),
        ],
    )
    def test_a_repository_name_over_the_cap_is_pulled_from_by_no_uri(
        self, length: int, pulled: str | None
    ) -> None:
        """The policy evaluation stops at such a name, so the stated names are asked."""
        name = "r" * length
        uri = f"123456789012.dkr.ecr.us-east-1.amazonaws.com/{name}:latest"
        data = template(Images=repository(name), **agent("runtime", PULL_ANY, uri=uri))
        graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data))
        (image,) = access_adapters.container_repositories(
            only_scope(graph).nodes["Agent"], only_scope(graph)
        )

        assert StatedNames(only_scope(graph)).pulled(image) == pulled


# -- Whole scans with the index switched off ----------------------------------------------------


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def report_of(engine: HybridEngine, data: dict[str, Any], *, plan: bool = False) -> str:
    parser = TerraformPlanParser(resolve=True) if plan else CloudFormationParser(resolve=True)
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
        "over-the-cap": {"Fn::Sub": "z" + "q" * MAX_PATTERN_LENGTH + "${MemoryName}"},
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
        monkeypatch.setattr(OpenNames, "owned_candidates", index_off)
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
        names = StatedNames(
            only_scope(InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data)))
        )
        monkeypatch.setattr(access, "texts_equal", counting)
        monkeypatch.setattr(OpenNames, "owned_candidates", index_off)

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

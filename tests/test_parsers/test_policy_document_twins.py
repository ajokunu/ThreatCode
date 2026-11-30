"""A recovered policy document never contradicts what the provider renders.

The fixture ``terraform_refs/policy_twins`` is real ``terraform show -json`` output in
which every policy document exists twice. The ``_known`` twin holds only values that
are known while planning: the provider renders it and the plan holds its JSON text.
The ``_deferred`` twin is the same document with one input that is known only after
apply, so the plan holds no text and the document is recovered from its arguments.

The rendered twin is the provider's own answer to what the document looks like: its
defaults, how it merges source and override documents, which ``Id`` and ``Version``
win, which statement replaces which by ``Sid``. What is recovered for the deferred twin
may say less (the part that is only known after apply is unknown), and it may never say
anything else.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.values_support import parse_resolved
from threatcode.ir._build import (
    text_scalar,
)
from threatcode.ir.policy_documents import RecoveredDocument, RenderedDocument
from threatcode.ir.resolved import (
    ListValue,
    MapValue,
    Scalar,
    Value,
    ValueState,
    elements,
    lookup,
    state_of,
)
from threatcode.parsers.base import ParsedOutput

FIXTURE = Path(__file__).parent.parent / "fixtures" / "terraform_refs" / "policy_twins"

# Every pair of twins of the fixture: NAME_known and NAME_deferred
TWINS = [
    "merged",
    "sources",
    "old",
    "all_old",
    "own_id",
    "overridden",
    "replaced",
    "chained",
    "bare",
    "shapes",
    "ordered",
    "mixed",
]


@pytest.fixture(scope="module")
def twins() -> ParsedOutput:
    return parse_resolved(FIXTURE / "plan.json")


def rendered(parsed: ParsedOutput, name: str) -> MapValue:
    """The document of the known twin, as the provider rendered it."""
    policy = next(r for r in parsed.resources if r.address == f"aws_iam_role_policy.{name}_known")
    assert policy.resolution.attribute_state("policy") is ValueState.KNOWN
    document = policy.resolution.policy_document("policy")
    assert isinstance(document, RenderedDocument), document
    return document.document


def recovered(parsed: ParsedOutput, name: str) -> MapValue:
    """The document of the deferred twin, as it was recovered from the plan."""
    address = f"aws_iam_role_policy.{name}_deferred"
    policy = next(r for r in parsed.resources if r.address == address)
    assert policy.resolution.attribute_state("policy") is ValueState.UNKNOWN
    document = policy.resolution.policy_document("policy")
    assert isinstance(document, RecoveredDocument), document
    assert document.source == f"data.aws_iam_policy_document.{name}_deferred"
    return document.document


def _is_unknown(value: Value | None) -> bool:
    return isinstance(value, Scalar) and value.text is None


def contradictions(found: Value | None, provider: Value | None, path: str = "") -> list[str]:
    """Where a recovered value says something else than the rendered one.

    A part that is unknown says nothing, so it contradicts nothing. Everything else is
    held against the rendered value the way IAM reads a policy: a single value and a
    list of one are the same, and the members of a list that is not a list of
    statements have no order (the provider sorts them).
    """
    where = path or "the document"
    if _is_unknown(found):
        return []
    if found is None:
        return [] if provider is None else [f"{where}: absent, and the provider renders it"]
    if provider is None:
        return [f"{where}: set, and the provider renders nothing"]
    if isinstance(found, MapValue):
        if not isinstance(provider, MapValue):
            return [f"{where}: a mapping, and the provider renders something else"]
        problems: list[str] = []
        if found.rest is None:
            problems += [
                f"{path}.{key}: absent, and the provider renders it"
                for key in provider.keys()
                if key not in found.keys()
            ]
        for key, value in found.entries:
            problems += contradictions(value, provider.get(key), f"{path}.{key}")
        return problems
    ours = elements(found)
    theirs = elements(provider)
    if any(isinstance(member.value, MapValue) for member in (*ours, *theirs)):
        # Statements, and anything else made of mappings: one by one, in order
        if len(ours) != len(theirs):
            return [f"{where}: {len(ours)} members, and the provider renders {len(theirs)}"]
        problems = []
        for index, (mine, other) in enumerate(zip(ours, theirs)):
            problems += contradictions(mine.value, other.value, f"{path}.{index}")
        return problems
    open_ended = isinstance(found, ListValue) and found.rest is not None
    known = [member.value.text for member in ours if isinstance(member.value, Scalar)]
    texts = [text for text in known if text is not None]
    provided = [member.value.text for member in theirs if isinstance(member.value, Scalar)]
    problems = [
        f"{where}: holds {text!r}, and the provider does not render it"
        for text in texts
        if text not in provided
    ]
    if not open_ended and len(ours) != len(theirs):
        problems.append(f"{where}: {len(ours)} members, and the provider renders {len(theirs)}")
    return problems


class TestTheComparison:
    """The comparison finds what it is there to find."""

    A = text_scalar("a")

    def test_equal_values_do_not_contradict(self) -> None:
        document = MapValue((("Id", self.A), ("Statement", ListValue((MapValue(),)))))
        assert contradictions(document, document) == []

    def test_a_single_value_and_a_list_of_one_are_the_same(self) -> None:
        assert contradictions(ListValue((self.A,)), self.A) == []
        assert contradictions(self.A, ListValue((self.A,))) == []

    def test_the_order_of_plain_members_does_not_count(self) -> None:
        one = ListValue((text_scalar("a"), text_scalar("b")))
        other = ListValue((text_scalar("b"), text_scalar("a")))
        assert contradictions(one, other) == []

    @pytest.mark.parametrize(
        ("found", "provider"),
        [
            (text_scalar("a"), text_scalar("b")),
            (None, text_scalar("b")),
            (text_scalar("a"), None),
            (MapValue(), MapValue((("Id", text_scalar("x")),))),
            (MapValue((("Id", text_scalar("x")),)), MapValue()),
            (ListValue((text_scalar("a"),)), ListValue((text_scalar("a"), text_scalar("b")))),
            (ListValue((MapValue(),)), ListValue((MapValue(), MapValue()))),
            (
                ListValue((MapValue((("Sid", text_scalar("A")),)),)),
                ListValue((MapValue((("Sid", text_scalar("B")),)),)),
            ),
        ],
    )
    def test_a_difference_is_found(self, found: Value | None, provider: Value | None) -> None:
        assert contradictions(found, provider) != []


class TestTwins:
    @pytest.mark.parametrize("name", TWINS)
    def test_the_recovered_document_never_contradicts_the_rendered_one(
        self, twins: ParsedOutput, name: str
    ) -> None:
        assert contradictions(recovered(twins, name), rendered(twins, name)) == []

    @pytest.mark.parametrize("name", TWINS)
    def test_the_recovered_document_says_nearly_as_much(
        self, twins: ParsedOutput, name: str
    ) -> None:
        # Only what reads the bucket is unknown: at most one leaf per statement, and
        # the Id of the document that sets it from the bucket
        document = recovered(twins, name)
        unknown = [
            path
            for path in _leaves(document)
            if state_of(lookup(document, path)) is not ValueState.KNOWN
        ]
        assert unknown, "a deferred twin holds something that is known only after apply"
        assert all(path[-2:-1] == ("Resource",) or path == ("Id",) for path in unknown), unknown

    @pytest.mark.parametrize(
        ("name", "version", "policy_id"),
        [
            # The Id of the one source that has one
            ("merged", "2012-10-17", "base-id"),
            # The Id of the last source
            ("sources", "2012-10-17", "second-id"),
            # The own version 2008-10-17 is raised by the source
            ("old", "2012-10-17", "base-id"),
            # Nothing raises it, and nothing has an Id
            ("all_old", "2008-10-17", None),
            # The own Id comes after the source
            ("own_id", "2012-10-17", "own-id"),
            # The override comes after the own document
            ("overridden", "2012-10-17", "over-id"),
            ("replaced", "2012-10-17", "base-id"),
            # Through a source that is itself deferred and merged
            ("chained", "2012-10-17", "base-id"),
            # The last source, whichever name sorts first
            ("ordered", "2012-10-17", "early-id"),
            ("mixed", "2012-10-17", "base-id"),
        ],
    )
    def test_version_and_id_are_the_ones_the_provider_keeps(
        self, twins: ParsedOutput, name: str, version: str, policy_id: str | None
    ) -> None:
        document = recovered(twins, name)
        provider = rendered(twins, name)
        assert provider.get("Version") == text_scalar(version)
        assert document.get("Version") == text_scalar(version)
        expected = text_scalar(policy_id) if policy_id is not None else None
        assert provider.get("Id") == expected
        assert document.get("Id") == expected

    @pytest.mark.parametrize(
        ("name", "sids"),
        [
            ("merged", ["Base", "Own"]),
            ("sources", ["Base", "Second", None]),
            # The override replaces Shared where it stands and appends its other statement
            ("overridden", ["Shared", "Kept", None]),
            # The own statement replaces the one of the source where that stood
            ("replaced", ["Base", "Extra"]),
            ("chained", ["Base", "Own", "Outer"]),
            # In the order of the list, not of the names
            ("ordered", ["Late", "Early"]),
            ("mixed", ["Late", "Base"]),
        ],
    )
    def test_statements_stand_where_the_provider_puts_them(
        self, twins: ParsedOutput, name: str, sids: list[str | None]
    ) -> None:
        for document in (recovered(twins, name), rendered(twins, name)):
            found = [
                member.value.get("Sid") if isinstance(member.value, MapValue) else "?"
                for member in elements(document.get("Statement"))
            ]
            assert found == [text_scalar(sid) if sid is not None else None for sid in sids]

    def test_a_statement_that_replaces_another_is_the_later_one(self, twins: ParsedOutput) -> None:
        # Shared: the own statement allows, the override denies
        overridden = recovered(twins, "overridden")
        assert lookup(overridden, "Statement.0.Effect") == text_scalar("Deny")
        kept = [member.value for member in elements(lookup(overridden, "Statement.0.Resource"))]
        assert kept == [text_scalar("arn:aws:s3:::example-twins-fixed/keep/*")]
        # Base: the source lists buckets, the own statement reads objects
        replaced = recovered(twins, "replaced")
        actions = [member.value for member in elements(lookup(replaced, "Statement.0.Action"))]
        assert actions == [text_scalar("s3:GetObject")]

    def test_a_document_without_statements_has_no_statement_element(
        self, twins: ParsedOutput
    ) -> None:
        assert rendered(twins, "bare").keys() == ("Version", "Id")
        document = recovered(twins, "bare")
        assert document.keys() == ("Version", "Id")
        # Its Id is the one input that is known only after apply
        assert state_of(document.get("Id")) is ValueState.UNKNOWN
        assert state_of(lookup(document, "Statement")) is ValueState.ABSENT


def _leaves(value: Value | None, path: tuple[str | int, ...] = ()) -> list[tuple[str | int, ...]]:
    """The paths of the scalars of a document."""
    if isinstance(value, MapValue):
        return [leaf for key, child in value.entries for leaf in _leaves(child, (*path, key))]
    if isinstance(value, ListValue):
        return [
            leaf
            for index, child in enumerate(value.items)
            for leaf in _leaves(child, (*path, index))
        ]
    return [path]

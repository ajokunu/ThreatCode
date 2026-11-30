"""The rule of resolution cannot be broken where a value happens to be built.

"Known" is said only of text that is exactly what will be deployed, "absent" only when
the input positively shows that nothing is set, and two unknown parts are never the
same text by accident. Each of the three is made in one place
(``threatcode.ir._build``): known text by ``known`` with a ``Proof``, an unknown part by
the ``Unknowns`` of its resource, and what is not set by ``absent``, ``closed_map`` and
``closed_list`` with a ``Complete`` proof.

These tests read the source of every module that builds values and fail when one of
them goes around those makers. They are about the shape of the code, so that the next
value a parser builds cannot be known or absent by default.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import threatcode.ir._build as build
import threatcode.ir.attributes as attributes
import threatcode.ir.policy_documents as policy_documents
import threatcode.ir.resolved as resolved
from threatcode.ir._build import (
    Complete,
    Proof,
    Unknowns,
    absent,
    closed_list,
    closed_map,
    known,
    known_scalar,
)
from threatcode.ir.resolved import ListValue, Literal, MapValue, Scalar, Unknown, UnknownReason

SOURCE = Path(build.__file__).parent.parent

# The modules that build resolved values. ``_build`` is where the makers are.
BUILDERS = [
    "parsers/cloudformation.py",
    "parsers/cloudformation_refs.py",
    "parsers/terraform_plan.py",
    "parsers/terraform_refs.py",
    "parsers/terraform_policy_document.py",
    "parsers/terraform_hcl.py",
    "ir/policy_documents.py",
    "ir/attributes.py",
    "ir/graph.py",
    "ir/nodes.py",
]


def calls(tree: ast.AST) -> list[ast.Call]:
    return [node for node in ast.walk(tree) if isinstance(node, ast.Call)]


def name_of(call: ast.Call) -> str:
    function = call.func
    if isinstance(function, ast.Name):
        return function.id
    if isinstance(function, ast.Attribute):
        return function.attr
    return ""


def imports_name(tree: ast.Module, module: str, name: str) -> bool:
    """Whether ``tree`` imports ``name`` from ``module``, and not also from ``ir.resolved``."""
    sources = {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and any(alias.name == name for alias in node.names)
    }
    return module in sources and "threatcode.ir.resolved" not in sources


def parsed(module: str) -> ast.Module:
    return ast.parse((SOURCE / module).read_text(encoding="utf-8"))


def where(module: str, node: ast.AST) -> str:
    return f"{module}:{getattr(node, 'lineno', '?')}"


@pytest.mark.parametrize("module", BUILDERS)
class TestValuesAreMadeInOnePlace:
    def test_no_literal_is_made_outside_the_maker(self, module: str) -> None:
        # Known text: only known(text, Proof.X) and known_scalar(value, Proof.X)
        made = [
            where(module, call)
            for call in calls(parsed(module))
            if name_of(call) in ("Literal", "text_scalar")
        ]
        assert made == []

    def test_no_empty_scalar_is_made(self, module: str) -> None:
        # Scalar() is the empty string, which is known text
        made = [
            where(module, call)
            for call in calls(parsed(module))
            if name_of(call) == "Scalar" and not call.args and not call.keywords
        ]
        assert made == []

    def test_known_text_names_its_proof(self, module: str) -> None:
        for call in calls(parsed(module)):
            if name_of(call) in ("known", "known_scalar"):
                proof = call.args[1] if len(call.args) > 1 else None
                named = (
                    isinstance(proof, ast.Attribute)
                    and isinstance(proof.value, ast.Name)
                    and proof.value.id == "Proof"
                )
                assert named, where(module, call)

    def test_no_unknown_part_is_made_outside_the_maker(self, module: str) -> None:
        # An unknown part made by hand has no occurrence: it equals every other one
        # that was written the same way. A module that takes ``Unknown`` from
        # ``threatcode.values`` (1.0.0's marker for the rules, a str) makes that one,
        # which is not a resolved value
        tree = parsed(module)
        theirs = imports_name(tree, "threatcode.values", "Unknown")
        names = {"unknown_map"} if theirs else {"Unknown", "unknown_map"}
        made = [where(module, call) for call in calls(tree) if name_of(call) in names]
        assert made == []

    def test_no_container_is_made_outside_the_makers(self, module: str) -> None:
        # MapValue(...) and ListValue(...) are closed unless they are given a rest: a
        # container made by hand is "nothing else is set" by default
        made = [
            where(module, call)
            for call in calls(parsed(module))
            if name_of(call) in ("MapValue", "ListValue")
        ]
        assert made == []

    def test_a_closed_container_names_its_proof(self, module: str) -> None:
        for call in calls(parsed(module)):
            if name_of(call) in ("closed_map", "closed_list", "absent"):
                position = 0 if name_of(call) == "absent" else 1
                proof = call.args[position] if len(call.args) > position else None
                stated = isinstance(proof, ast.Attribute) and isinstance(proof.value, ast.Name)
                # A proof that was handed down is a name; it was stated where it came from
                handed_down = isinstance(proof, ast.Name)
                assert stated or handed_down, where(module, call)
                if isinstance(proof, ast.Attribute) and isinstance(proof.value, ast.Name):
                    assert proof.value.id == "Complete", where(module, call)

    def test_a_value_is_not_set_only_through_absent(self, module: str) -> None:
        # In a function that returns a value or None, None means "not set": it is said
        # with absent(Complete.X), never with a bare None
        bare: list[str] = []
        for function in ast.walk(parsed(module)):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if function.returns is None or ast.unparse(function.returns) != "Value | None":
                continue
            for node in ast.walk(function):
                if isinstance(node, ast.Return) and (
                    node.value is None
                    or (isinstance(node.value, ast.Constant) and node.value.value is None)
                ):
                    bare.append(where(module, node))
        assert bare == []


class TestTheMakersAskForTheirProof:
    def test_known_text_needs_a_proof(self) -> None:
        assert known("x", Proof.STATED) == Literal("x")
        assert known_scalar(True, Proof.PLANNED) == Scalar((Literal("true"),))
        with pytest.raises(TypeError):
            known("x", "stated")  # type: ignore[arg-type]

    @pytest.mark.parametrize("make", [closed_map, closed_list])
    def test_a_closed_container_needs_a_proof(self, make: object) -> None:
        assert closed_map((), Complete.READ_WHOLE) == MapValue()
        assert closed_list((), Complete.PLANNED) == ListValue()
        with pytest.raises(TypeError):
            make((), None)  # type: ignore[operator]

    def test_absent_needs_a_proof(self) -> None:
        assert absent(Complete.NO_VALUE) is None
        with pytest.raises(TypeError):
            absent(None)  # type: ignore[arg-type]

    def test_every_unknown_part_of_a_resource_is_its_own_occurrence(self) -> None:
        unknowns = Unknowns("aws_x.y")
        first = unknowns.part(UnknownReason.COMPUTED)
        second = unknowns.part(UnknownReason.COMPUTED)
        assert first != second
        assert first.occurrence is not None and second.occurrence is not None
        assert (first.occurrence.resource, first.occurrence.serial) == ("aws_x.y", 0)
        assert second.occurrence.serial == 1
        # Another resource counts for itself
        assert Unknowns("aws_x.z").part(UnknownReason.COMPUTED) != first

    def test_a_parameter_is_the_same_text_wherever_it_stands(self) -> None:
        one = Unknowns("A").part(UnknownReason.PARAMETER, "Stage")
        other = Unknowns("B").part(UnknownReason.PARAMETER, "Stage")
        assert one == other and one.occurrence is None
        assert one != Unknowns("A").part(UnknownReason.PARAMETER, "Region")


class TestThePublicNames:
    def test_values_exports_what_a_consumer_reads_and_nothing_that_builds(self) -> None:
        public = set(resolved.__all__)
        assert len(resolved.__all__) == len(public) == 34
        for name in public:
            assert hasattr(resolved, name), name
        builders = {
            "ResolutionBudget",
            "budget_for",
            "literal_value",
            "scalar",
            "text_scalar",
            "strongest",
            "weaken",
            "unknown_map",
            "collect_references",
            "size_of",
            "attribute_value",
            "OVER_BUDGET",
            "TOO_DEEP",
            "BASE_BUDGET",
        }
        assert not builders & public
        # They are not even there any more: building is the business of _build
        assert not [name for name in builders if hasattr(resolved, name)]

    def test_every_public_top_level_name_of_values_is_exported(self) -> None:
        tree = ast.parse(Path(resolved.__file__).read_text(encoding="utf-8"))
        defined: set[str] = set()
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                defined.add(node.name)
            elif isinstance(node, ast.Assign):
                defined.update(t.id for t in node.targets if isinstance(t, ast.Name))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                defined.add(node.target.id)
        public = {name for name in defined if not name.startswith("_")}
        assert public == set(resolved.__all__)

    def test_the_other_two_modules_export_their_types(self) -> None:
        assert attributes.__all__ == ["Resolution", "StandIn", "UnitResolution"]
        assert set(policy_documents.__all__) == {
            "DocumentChoice",
            "OpaqueDocument",
            "PolicyDocument",
            "Provenance",
            "RecoveredDocument",
            "RenderedDocument",
            "SingleDocument",
        }
        for name in policy_documents.__all__:
            assert hasattr(policy_documents, name)

    def test_an_unknown_part_made_by_hand_is_told_by_its_missing_occurrence(self) -> None:
        # What the makers prevent: two parts that read the same way are equal
        assert Unknown(UnknownReason.COMPUTED) == Unknown(UnknownReason.COMPUTED)

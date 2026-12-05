"""A value of which a part was not collected is a value that was not collected.

Review V2:

- A-2: a value that mixes a part a read of the account did not return with a part that
  is unknown for another reason (here the budget of the resolver) is filed as not
  collected, in either order of the parts, and the record of its policy says so;
- A-3: every ``RolePolicy`` the role assembly builds from something that was not
  collected says so in ``RolePolicy.not_collected``: the boundary that names a policy
  whose document was not collected, the policy that stands for what a read of a role
  did not return, the rest of a list of attached policies. A census of every place in
  ``src/threatcode`` that builds a ``RolePolicy`` fails when one appears that is neither
  driven here (or in ``test_why_opaque_not_collected``) with a value that was not
  collected nor exempted with its reason;
- a document of which a part was not collected and that states what AWS refuses is
  filed as not collected, never as one the input holds (``RolePolicy.stated``): that
  combination raised before.
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.test_agentcore.scope_support import scope_of
from tests.test_iam.test_roles_support import TERRAFORM_PLAN, cfn_role, resource
from tests.test_iam.test_why_opaque_not_collected import ALLOW, role_of, withheld
from threatcode.agentcore.access_scope import AccessScope
from threatcode.iam import assembly
from threatcode.iam.roles import RoleModel
from threatcode.ir import resolved as ir
from threatcode.models.report import NotEvaluableReason
from threatcode.parsers.base import ParsedResource

WHY = NotEvaluableReason
MISSING = "the policy of the role, which was not collected: it was denied"
NOT_COLLECTED = ir.Unknown(ir.UnknownReason.NOT_COLLECTED, MISSING)
BUDGET = ir.Unknown(ir.UnknownReason.BUDGET)
SOURCE = Path(assembly.__file__).resolve().parents[1]


def not_collected(detail: str = MISSING) -> ir.Scalar:
    return ir.Scalar((ir.Unknown(ir.UnknownReason.NOT_COLLECTED, detail),))


def text(value: str) -> ir.Scalar:
    return ir.Scalar((ir.Literal(value),))


def filed(role: RoleModel) -> list[tuple[NotEvaluableReason, str]]:
    return sorted((gap.reason, gap.detail) for gap in role.not_evaluable)


# -- A-2: one reason for a value that was partly not collected ---------------------------------


@pytest.mark.parametrize(
    "parts",
    [(NOT_COLLECTED, BUDGET), (BUDGET, NOT_COLLECTED)],
    ids=["not-collected-first", "budget-first"],
)
def test_a_value_of_which_a_part_was_not_collected_is_filed_as_not_collected(
    parts: tuple[ir.Unknown, ...],
) -> None:
    held = cfn_role(Policies=[{"PolicyName": "p", "PolicyDocument": ALLOW}])
    path = ("Policies", 0, "PolicyDocument")
    role = role_of(withheld({"Role": held}, "Role", path, ir.Scalar(parts)))

    (policy,) = [policy for policy in role.identity if policy.label.endswith("PolicyDocument")]
    assert policy.not_collected == MISSING
    assert [entry for entry in filed(role) if entry[1].startswith(policy.label)] == [
        (WHY.NOT_COLLECTED, f"{policy.label}: {MISSING}")
    ]
    assert WHY.POLICY_OPAQUE not in {reason for reason, _ in filed(role)}


def test_the_detail_names_only_what_was_not_collected() -> None:
    value = ir.ListValue((ir.Scalar((BUDGET,)), not_collected("a"), not_collected("b")))
    assert assembly.not_collected_detail(value) == "a; b"
    assert assembly.not_collected_detail(ir.ListValue((), rest=not_collected("a"))) == "a"
    assert assembly.not_collected_detail(ir.Scalar((BUDGET,))) == ""
    assert assembly.not_collected_detail(None) == ""


# -- a document that states what AWS refuses, of which a part was not collected ----------------


def test_a_refused_document_of_which_a_part_was_not_collected_is_not_collected() -> None:
    refused = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Maybe", "Action": "s3:GetObject", "Resource": "*"}],
    }
    held = cfn_role(Policies=[{"PolicyName": "p", "PolicyDocument": refused}])
    path = ("Policies", 0, "PolicyDocument", "Statement", 0, "Resource")
    role = role_of(withheld({"Role": held}, "Role", path, not_collected()))

    (policy,) = [policy for policy in role.identity if policy.label.endswith("PolicyDocument")]
    assert policy.not_collected == MISSING
    assert not policy.stated
    assert WHY.POLICY_UNREADABLE not in {reason for reason, _ in filed(role)}


# -- A-3: the record says so wherever it is built ------------------------------------------------


def test_a_boundary_that_names_a_policy_not_collected_says_so_in_its_record() -> None:
    resources = {
        "Role": cfn_role(PermissionsBoundary={"Ref": "Cap"}),
        "Cap": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {"PolicyDocument": ALLOW}},
    }
    role = role_of(withheld(resources, "Cap", ("PolicyDocument",), not_collected()))

    assert role.boundary is not None
    assert role.boundary.not_collected == MISSING
    assert filed(role) == [(WHY.NOT_COLLECTED, f"Cap#PolicyDocument: {MISSING}")]


ROLE = "aws_iam_role.agent"
EXCLUSIVE = "aws_iam_role_policy_attachments_exclusive.only"


def plan_graph(*resources: ParsedResource, gaps: tuple[ir.Gap, ...] = ()) -> AccessScope:
    role = resource(
        "aws_iam_role",
        ROLE,
        {"name": "agent"},
        resolved=ir.MapValue(
            (("name", text("agent")), ("arn", text("arn:aws:iam::123456789012:role/agent")))
        ),
    )
    return scope_of([role, *resources], TERRAFORM_PLAN, gaps=gaps)


def test_the_policy_that_stands_for_a_read_of_a_role_not_collected_says_so() -> None:
    gap = ir.Gap.role_policies_not_collected(ROLE, "what IAM holds about the role", "denied")
    role = role_of(plan_graph(gaps=(gap,)), ROLE)

    (stands_for,) = [policy for policy in role.identity if "(not_collected)" in policy.label]
    assert stands_for.not_collected == "what IAM holds about the role was not collected: denied"
    assert (WHY.NOT_COLLECTED, stands_for.not_collected) in filed(role)


@pytest.mark.parametrize("rest", ["not collected", "budget"])
def test_the_rest_of_a_list_of_attached_policies_not_collected_says_so(rest: str) -> None:
    more = not_collected() if rest == "not collected" else ir.Scalar((BUDGET,))
    attachment = resource(
        "aws_iam_role_policy_attachments_exclusive",
        EXCLUSIVE,
        {"role_name": "agent"},
        resolved=ir.MapValue(
            (("role_name", text("agent")), ("policy_arns", ir.ListValue((), rest=more)))
        ),
    )
    role = role_of(plan_graph(attachment), ROLE)

    label = f"{EXCLUSIVE}#policy_arns"
    (policy,) = [policy for policy in role.identity if policy.label == label]
    entries = [entry for entry in filed(role) if entry[1].startswith(label)]
    if rest == "not collected":
        assert policy.not_collected == MISSING
        assert entries == [(WHY.NOT_COLLECTED, f"{label}: {MISSING}")]
    else:
        assert not policy.not_collected
        assert (
            WHY.MANAGED_POLICY_UNKNOWN,
            f"{label}: the list of policies may hold more than the input shows",
        ) in entries
        assert WHY.NOT_COLLECTED not in {reason for reason, _ in entries}


# -- the census of the places that build a RolePolicy --------------------------------------------

# Every function of src/threatcode that builds a RolePolicy, with how many times, and
# either the test that drives it with a value that was not collected or why it never
# builds one from such a value. A new place fails the census until it is listed here.
DRIVEN = "driven with a value that was not collected"
BUILDERS: dict[tuple[str, str], tuple[int, str]] = {
    ("iam/documents.py", "read_policy"): (
        2,
        "called only by roles.role_policy, which sets not_collected on what it returns "
        "(test_read_policy_of_documents_is_read_through_role_policy)",
    ),
    ("iam/assembly.py", "_unread"): (
        1,
        f"{DRIVEN}: test_the_record_built_for_a_list_not_collected_says_so",
    ),
    ("iam/assembly.py", "_managed_policy"): (
        1,
        f"{DRIVEN}: test_the_record_built_for_a_managed_policy_arn_not_collected_says_so",
    ),
    ("iam/assembly.py", "_more_attached"): (
        1,
        f"{DRIVEN}: test_the_rest_of_a_list_of_attached_policies_not_collected_says_so",
    ),
    ("iam/assembly.py", "_uncollected"): (
        1,
        f"{DRIVEN}: test_the_policy_that_stands_for_a_read_of_a_role_not_collected_says_so",
    ),
    ("iam/assembly.py", "_boundary"): (
        4,
        f"{DRIVEN}: test_a_boundary_not_collected_is_filed_once_and_its_record_says_so and "
        "test_a_boundary_that_names_a_policy_not_collected_says_so_in_its_record; the other "
        "two return a document that was read",
    ),
    ("iam/assembly.py", "_supplied_policy"): (1, "a document the user supplied, which was read"),
    ("iam/assembly.py", "_aws_managed"): (
        3,
        "an ARN that is known text: a value of which a part was not collected never is",
    ),
    ("iam/assembly.py", "_strays"): (
        1,
        "stands for many attachments together, none of them a value of its own; the "
        "collector writes no resource that attaches a policy to a role by reference",
    ),
    ("iam/assembly.py", "_unseen"): (
        1,
        "a gap that says what was not collected goes to _uncollected, never here",
    ),
    ("iam/assembly.py", "_looked_up"): (
        1,
        "stands for the policies attached outside the input to a role a plan reads through "
        "a data source, none of them a value of its own; a snapshot holds no data source",
    ),
}


def calls(match: Callable[[ast.Call], bool]) -> Counter[tuple[str, str]]:
    """Each call of src/threatcode that ``match`` takes, by file and innermost function."""
    found: Counter[tuple[str, str]] = Counter()

    def visit(node: ast.AST, where: str, function: str) -> None:
        for child in ast.iter_child_nodes(node):
            inner = (
                child.name
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                else function
            )
            if isinstance(child, ast.Call) and match(child):
                found[(where, function)] += 1
            visit(child, where, inner)

    for path in sorted(SOURCE.rglob("*.py")):
        visit(ast.parse(path.read_text(encoding="utf-8")), path.relative_to(SOURCE).as_posix(), "")
    return found


# -- Resolving what a name of a module stands for ------------------------------------------------
#
# The census finds the record by what a name stands for, not by how it is spelled: an import
# under another name, a call through the module or through a module that imports it again,
# a star import, and a name assigned the record all count. Resolution is by module, not by
# scope: every import and every simple assignment anywhere in a module binds its name in
# that module, so that a binding inside a function is seen as well.

RECORD = ("threatcode.iam.roles", "RolePolicy")
"""The module that defines ``RolePolicy`` and its name there."""


@dataclass(frozen=True)
class Module:
    """One module of the census: its dotted name, the label it is listed under and its tree."""

    name: str
    label: str
    tree: ast.Module
    package: bool


def modules_under(root: Path, package: str, prefix: str = "") -> list[Module]:
    """Every module of the package at ``root``; the label is the path below ``root``,
    after ``prefix``."""
    found: list[Module] = []
    for path in sorted(root.rglob("*.py")):
        parts = path.relative_to(root).with_suffix("").parts
        is_package = parts[-1] == "__init__"
        dotted = ".".join((package, *(parts[:-1] if is_package else parts)))
        label = prefix + path.relative_to(root).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found.append(Module(dotted, label, tree, is_package))
    return found


# What a name stands for: a module by its dotted name, or a name of a module
Bound = tuple[str, str]
_MODULE = ""


class Names:
    """What each name of each module stands for (see the comment above)."""

    def __init__(self, modules: list[Module]) -> None:
        self.modules = {module.name: module for module in modules}
        # By module, each name with what it is bound to: an import, or an expression
        self._bound: dict[str, dict[str, list[Bound | ast.expr]]] = {}
        self._stars: dict[str, list[str]] = {}
        self._defined: dict[str, set[str]] = {}
        self._known: dict[Bound, set[Bound]] = {}
        for module in modules:
            self._read(module)

    def _absolute(self, module: Module, base: str | None, level: int) -> str:
        if not level:
            return base or ""
        parts = module.name.split(".")
        # A package is its own first level; a module is in the package above it
        keep = len(parts) - level + (1 if module.package else 0)
        return ".".join([*parts[:keep], *([base] if base else [])])

    def _read(self, module: Module) -> None:
        bound: dict[str, list[Bound | ast.expr]] = {}
        defined: set[str] = set()
        stars: list[str] = []
        for node in ast.walk(module.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        bound.setdefault(alias.asname, []).append((alias.name, _MODULE))
                    else:
                        top = alias.name.split(".")[0]
                        bound.setdefault(top, []).append((top, _MODULE))
            elif isinstance(node, ast.ImportFrom):
                source = self._absolute(module, node.module, node.level)
                for alias in node.names:
                    if alias.name == "*":
                        stars.append(source)
                    elif f"{source}.{alias.name}" in self.modules:
                        bound.setdefault(alias.asname or alias.name, []).append(
                            (f"{source}.{alias.name}", _MODULE)
                        )
                    else:
                        bound.setdefault(alias.asname or alias.name, []).append(
                            (source, alias.name)
                        )
            elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                defined.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        bound.setdefault(target.id, []).append(node.value)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                if isinstance(node.target, ast.Name):
                    bound.setdefault(node.target.id, []).append(node.value)
        self._bound[module.name] = bound
        self._stars[module.name] = stars
        self._defined[module.name] = defined

    def _exported(self, module: str) -> set[str]:
        """The names a star import of ``module`` binds: its ``__all__``, else its public names."""
        tree = self.modules[module].tree if module in self.modules else None
        if tree is None:
            return set()
        for node in tree.body:
            if (
                isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)
                and isinstance(node.value, (ast.List, ast.Tuple))
            ):
                return {
                    item.value
                    for item in node.value.elts
                    if isinstance(item, ast.Constant) and isinstance(item.value, str)
                }
        names = set(self._bound.get(module, {})) | self._defined.get(module, set())
        return {name for name in names if not name.startswith("_")}

    def of_name(self, module: str, name: str, seen: frozenset[Bound] = frozenset()) -> set[Bound]:
        """Everything ``name`` may stand for in ``module``: each binding, followed through
        imports and assignments to where it is defined, or to a name of a module outside
        the census. Empty for a name nothing binds: what it is cannot be told."""
        key = (module, name)
        if key in seen:
            return set()
        if not seen and key in self._known:
            return self._known[key]
        found: set[Bound] = set()
        for binding in self._bound.get(module, {}).get(name, []):
            if isinstance(binding, ast.expr):
                found |= self.of_expression(module, binding, seen | {key})
            elif binding[1] == _MODULE or binding[0] not in self.modules:
                # A module, or a name of a module outside the census
                found.add(binding)
            else:
                found |= self.of_name(binding[0], binding[1], seen | {key})
        for source in self._stars.get(module, []):
            if name in self._exported(source):
                found |= self.of_name(source, name, seen | {key})
        if name in self._defined.get(module, set()):
            found.add(key)
        if not seen:
            self._known[key] = found
        return found

    def of_expression(
        self, module: str, expression: ast.expr, seen: frozenset[Bound] = frozenset()
    ) -> set[Bound]:
        """Everything an expression that names something may stand for; empty for one
        that names nothing (a call, a constant)."""
        if isinstance(expression, ast.Name):
            return self.of_name(module, expression.id, seen)
        if isinstance(expression, ast.Attribute):
            found: set[Bound] = set()
            for base, attribute in self.of_expression(module, expression.value, seen):
                if attribute != _MODULE:
                    continue
                inner = f"{base}.{expression.attr}"
                if inner in self.modules:
                    found.add((inner, _MODULE))
                elif base not in self.modules:
                    found.add((base, expression.attr))
                else:
                    found |= self.of_name(base, expression.attr, seen)
            return found
        return set()


def builders(
    modules: list[Module], record: Bound = RECORD, *, by_spelling: bool = True
) -> Counter[tuple[str, str]]:
    """Each call that builds ``record``, by the label of its module and its innermost
    function: a call of anything that may stand for the record, and, as before, of a
    name or an attribute spelled like it that stands for nothing the census knows
    (``by_spelling``; the tests of the resolution leave that out)."""
    names = Names(modules)
    found: Counter[tuple[str, str]] = Counter()

    def builds(module: str, call: ast.Call) -> bool:
        meant = names.of_expression(module, call.func)
        if record in meant:
            return True
        if not by_spelling:
            return False
        spelled = call.func.id if isinstance(call.func, ast.Name) else None
        if isinstance(call.func, ast.Attribute):
            spelled = call.func.attr
        known = {bound for bound in meant if bound[0] in names.modules}
        return spelled == record[1] and not known

    def visit(module: Module, node: ast.AST, function: str) -> None:
        for child in ast.iter_child_nodes(node):
            inner = (
                child.name
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                else function
            )
            if isinstance(child, ast.Call) and builds(module.name, child):
                found[(module.label, function)] += 1
            visit(module, child, inner)

    for module in modules:
        visit(module, module.tree, "")
    return found


def handed_on(modules: list[Module], record: Bound = RECORD) -> list[tuple[str, int]]:
    """Each place that hands the record on as a value, by label and line: anything but a
    call of it, an annotation, the class of ``isinstance`` or ``issubclass``, the base of
    an attribute read (``RolePolicy.__doc__``) and the value of an assignment, which
    ``Names`` follows. Such a value can build the record where the census cannot see it
    (``functools.partial(RolePolicy, ...)``)."""
    names = Names(modules)
    found: list[tuple[str, int]] = []
    for module in modules:
        allowed: set[int] = set()
        for node in ast.walk(module.tree):
            annotations: list[ast.expr | None] = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                arguments = node.args
                every = [
                    *arguments.posonlyargs,
                    *arguments.args,
                    *arguments.kwonlyargs,
                    *(a for a in (arguments.vararg, arguments.kwarg) if a is not None),
                ]
                annotations = [node.returns, *(a.annotation for a in every)]
            elif isinstance(node, ast.AnnAssign):
                annotations = [node.annotation]
                if node.value is not None and isinstance(node.target, ast.Name):
                    allowed.add(id(node.value))
            elif isinstance(node, ast.Call):
                allowed.add(id(node.func))
                if (
                    isinstance(node.func, ast.Name)
                    and node.func.id in ("isinstance", "issubclass")
                    and len(node.args) == 2
                ):
                    annotations = [node.args[1]]
            elif isinstance(node, ast.Attribute):
                allowed.add(id(node.value))
            elif isinstance(node, ast.NamedExpr) or (
                isinstance(node, ast.Assign)
                and all(isinstance(target, ast.Name) for target in node.targets)
            ):
                # A name assigned the record is followed by ``Names``; an attribute or an
                # item assigned it is not, and is handed on
                allowed.add(id(node.value))
            for annotation in annotations:
                if annotation is not None:
                    allowed.update(id(part) for part in ast.walk(annotation))
        for node in ast.walk(module.tree):
            if not isinstance(node, (ast.Name, ast.Attribute)) or id(node) in allowed:
                continue
            if not isinstance(node.ctx, ast.Load):
                continue
            if record in names.of_expression(module.name, node):
                found.append((module.label, node.lineno))
    return found


def test_every_place_that_builds_a_role_policy_is_listed() -> None:
    built = builders(modules_under(SOURCE, "threatcode"))
    assert dict(built) == {place: count for place, (count, _) in BUILDERS.items()}


def test_no_place_hands_the_role_policy_class_on() -> None:
    assert handed_on(modules_under(SOURCE, "threatcode")) == []


# Small modules of a package of their own that build the record in each way the census
# must see, beside the real source, whose ``threatcode.iam.roles`` defines it
BUILDS_IT = "RolePolicy('label', None, None)"
WAYS: dict[str, str] = {
    "direct.py": (
        f"from threatcode.iam.roles import RolePolicy\n\ndef build():\n    return {BUILDS_IT}\n"
    ),
    "aliased.py": (
        "from threatcode.iam.roles import RolePolicy as _RP\n\n"
        "def build():\n    return _RP('label', None, None)\n"
    ),
    "through_the_module.py": (
        "from threatcode.iam import roles\n\n"
        "def build():\n    return roles.RolePolicy('label', None, None)\n"
    ),
    "through_an_alias_of_the_module.py": (
        "import threatcode.iam.roles as r\n\n"
        "def build():\n    return r.RolePolicy('label', None, None)\n"
    ),
    "through_the_dotted_module.py": (
        "import threatcode.iam.roles\n\n"
        "def build():\n    return threatcode.iam.roles.RolePolicy('label', None, None)\n"
    ),
    "through_the_top_package.py": (
        "import threatcode\n\n"
        "def build():\n    return threatcode.iam.roles.RolePolicy('label', None, None)\n"
    ),
    "imported_in_the_function.py": (
        "def build():\n"
        "    from threatcode.iam.roles import RolePolicy as Local\n"
        "    return Local('label', None, None)\n"
    ),
    "assigned.py": (
        "from threatcode.iam import roles\n\nMake = roles.RolePolicy\n\n"
        "def build():\n    make = Make\n    return make('label', None, None)\n"
    ),
    "starred.py": f"from threatcode.iam.roles import *\n\ndef build():\n    return {BUILDS_IT}\n",
    "again.py": "from threatcode.iam.roles import RolePolicy as Exported\n",
    "from_again.py": (
        "from pkg.again import Exported\n\ndef build():\n    return Exported('label', None, None)\n"
    ),
    "relative.py": (
        "from .again import Exported as Again\nfrom . import again\n\n"
        "def build():\n    return Again('label', None, None)\n\n"
        "def build_through():\n    return again.Exported('label', None, None)\n"
    ),
}
NOT_IT: dict[str, str] = {
    "another_class.py": ("class RolePolicy:\n    pass\n\ndef build():\n    return RolePolicy()\n"),
    "another_function.py": (
        "from threatcode.iam import roles\n\n"
        "def build():\n    return roles.role_policy(None, None, None)\n"
    ),
    "only_read.py": (
        "from threatcode.iam.roles import RolePolicy as R\n\n"
        "def check(x: R) -> R:\n"
        "    assert isinstance(x, R)\n"
        "    return R.__doc__ and x\n"
    ),
}


def _package(tmp_path: Path, files: dict[str, str]) -> list[Module]:
    root = tmp_path / "pkg"
    root.mkdir()
    (root / "__init__.py").write_text("", encoding="utf-8")
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    return [*modules_under(SOURCE, "threatcode"), *modules_under(root, "pkg", "pkg/")]


@pytest.mark.parametrize("by_spelling", [True, False], ids=["census", "resolution-alone"])
def test_the_census_sees_the_record_built_in_every_way(tmp_path: Path, by_spelling: bool) -> None:
    """Each way is found by what its name stands for; the spelling alone, which the census
    also counts, finds none of the aliased ones."""
    built = builders(_package(tmp_path, {**WAYS, **NOT_IT}), by_spelling=by_spelling)
    found = {place: count for place, count in built.items() if place[0].startswith("pkg/")}
    expected = {(f"pkg/{name}", "build"): 1 for name in WAYS if name != "again.py"}
    expected[("pkg/relative.py", "build_through")] = 1
    assert found == expected


def test_the_real_source_is_found_by_resolution_alone() -> None:
    """Every place the census lists is found by what its names stand for, none by spelling."""
    modules = modules_under(SOURCE, "threatcode")
    assert builders(modules, by_spelling=False) == builders(modules)


def test_the_census_sees_the_class_handed_on(tmp_path: Path) -> None:
    files = {
        "partial.py": (
            "import functools\nfrom threatcode.iam import roles as r\n\n"
            "MAKE = functools.partial(r.RolePolicy, 'label')\n"
        ),
        "listed.py": "from threatcode.iam.roles import RolePolicy as R\n\nKINDS = [R]\n",
        **NOT_IT,
    }
    found = [place for place in handed_on(_package(tmp_path, files)) if place[0].startswith("pkg/")]
    assert sorted(found) == [("pkg/listed.py", 3), ("pkg/partial.py", 4)]


def test_read_policy_of_documents_is_read_through_role_policy() -> None:
    read = calls(
        lambda call: (
            isinstance(call.func, ast.Attribute)
            and call.func.attr == "read_policy"
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "documents"
        )
    )
    assert dict(read) == {("iam/roles.py", "role_policy"): 1}
    imported = [
        path.relative_to(SOURCE).as_posix()
        for path in sorted(SOURCE.rglob("*.py"))
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.ImportFrom)
        and node.module == "threatcode.iam.documents"
        and any(alias.name == "read_policy" for alias in node.names)
    ]
    assert imported == []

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
from pathlib import Path

import pytest

from tests.test_iam.test_roles_support import TERRAFORM_PLAN, cfn_role, resource
from tests.test_iam.test_why_opaque_not_collected import ALLOW, role_of, withheld
from threatcode.iam import assembly
from threatcode.iam.roles import RoleModel
from threatcode.ir import values as ir
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableReason
from threatcode.parsers.base import ParsedOutput, ParsedResource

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


def plan_graph(*resources: ParsedResource, gaps: tuple[ir.Gap, ...] = ()) -> InfraGraph:
    role = resource(
        "aws_iam_role",
        ROLE,
        {"name": "agent"},
        resolved=ir.MapValue(
            (("name", text("agent")), ("arn", text("arn:aws:iam::123456789012:role/agent")))
        ),
    )
    parsed = ParsedOutput(
        resources=[role, *resources],
        format_type=TERRAFORM_PLAN,
        gaps=list(gaps),
    )
    return InfraGraph.from_parsed(parsed)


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


def test_every_place_that_builds_a_role_policy_is_listed() -> None:
    built = calls(
        lambda call: (
            (isinstance(call.func, ast.Name) and call.func.id == "RolePolicy")
            or (isinstance(call.func, ast.Attribute) and call.func.attr == "RolePolicy")
        )
    )
    assert dict(built) == {place: count for place, (count, _) in BUILDERS.items()}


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

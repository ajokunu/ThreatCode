"""``why_opaque`` decides the reason of a policy that was not collected, in one place.

Review COLLECTOR-FIX-4:

- Z-1: a policy whose value a read of the account did not return
  (``RolePolicy.not_collected``) is filed as ``NOT_COLLECTED`` at each of the three
  places that ask ``why_opaque``, with no second reason for the same policy;
- Z-3: the record of such a policy says so wherever the role assembly builds it.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from tests.test_iam.test_roles_support import cfn_role
from threatcode.agentcore import access_paths
from threatcode.iam import assembly
from threatcode.iam.policy import OpaquePolicy
from threatcode.iam.roles import RoleModel, RolePolicy
from threatcode.ir import resolved as ir
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableKind, NotEvaluableReason
from threatcode.models.threat import PolicyProvenance
from threatcode.parsers.cloudformation import CloudFormationParser

MISSING = "what IAM holds about the role, which was not collected: it was denied"
WHY = NotEvaluableReason
ALLOW = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
}


def not_collected(detail: str = MISSING) -> ir.Scalar:
    return ir.Scalar((ir.Unknown(ir.UnknownReason.NOT_COLLECTED, detail),))


def withheld(
    resources: dict[str, Any], address: str, path: tuple[str | int, ...], value: ir.Value
) -> InfraGraph:
    """The graph of a template in which the value at ``path`` of a resource was not collected."""
    template = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
    parsed = CloudFormationParser(resolve=True).parse(template)
    (found,) = [item for item in parsed.resources if item.address == address]
    assert isinstance(found.resolution.resolved, ir.MapValue)

    def put(into: ir.Value, rest: tuple[str | int, ...]) -> ir.Value:
        if not rest:
            return value
        head, tail = rest[0], rest[1:]
        if isinstance(into, ir.MapValue) and isinstance(head, str):
            entries = tuple((k, put(v, tail) if k == head else v) for k, v in into.entries)
            return replace(into, entries=entries)
        assert isinstance(into, ir.ListValue) and isinstance(head, int)
        items = tuple(put(v, tail) if i == head else v for i, v in enumerate(into.items))
        return replace(into, items=items)

    found.resolution.resolved = put(found.resolution.resolved, path)  # type: ignore[assignment]
    return only_scope(InfraGraph.from_parsed(parsed))


def role_of(graph: InfraGraph, address: str = "Role") -> RoleModel:
    found = graph.roles.get(address)
    assert found is not None
    return found


def reasons_by_label(role: RoleModel) -> dict[str, list[WHY]]:
    found: dict[str, list[WHY]] = {}
    for gap in role.not_evaluable:
        found.setdefault(gap.detail.split(": ")[0], []).append(gap.reason)
    return found


def test_the_reason_of_a_policy_that_was_not_collected_is_decided_first() -> None:
    label = "Role#PermissionsBoundary"
    missing = RolePolicy(
        label,
        PolicyProvenance.OPAQUE,
        OpaquePolicy("x", label, over_limit=True),
        not_collected=MISSING,
    )
    assert assembly.why_opaque(missing, WHY.BOUNDARY_OPAQUE) is WHY.NOT_COLLECTED
    read = RolePolicy(label, PolicyProvenance.OPAQUE, OpaquePolicy("x", label, over_limit=True))
    assert assembly.why_opaque(read, WHY.BOUNDARY_OPAQUE) is WHY.EVALUATION_LIMIT
    stated = RolePolicy(label, PolicyProvenance.OPAQUE, OpaquePolicy("x", label), stated=True)
    assert assembly.why_opaque(stated, WHY.BOUNDARY_OPAQUE) is WHY.POLICY_UNREADABLE
    plain = RolePolicy(label, PolicyProvenance.OPAQUE, OpaquePolicy("x", label))
    assert assembly.why_opaque(plain, WHY.BOUNDARY_OPAQUE) is WHY.BOUNDARY_OPAQUE


# -- the call in opaque_gap: trust, identity, managed ----------------------------------------


@pytest.mark.parametrize(
    ("path", "label"),
    [
        (("AssumeRolePolicyDocument",), "Role#AssumeRolePolicyDocument"),
        (("Policies", 0, "PolicyDocument"), "Role#Policies[0].PolicyDocument"),
    ],
    ids=["trust", "inline"],
)
def test_a_policy_not_collected_is_filed_once_by_opaque_gap(
    path: tuple[str | int, ...], label: str
) -> None:
    role_resource = cfn_role(Policies=[{"PolicyName": "p", "PolicyDocument": ALLOW}])
    role = role_of(withheld({"Role": role_resource}, "Role", path, not_collected()), "Role")
    filed = reasons_by_label(role)
    assert filed
    assert all(reasons == [WHY.NOT_COLLECTED] for reasons in filed.values()), filed
    assert any(name.endswith(path[-1]) for name in filed if isinstance(path[-1], str)), filed


def test_a_list_of_managed_policies_not_collected_is_filed_once() -> None:
    resource = cfn_role(ManagedPolicyArns=["arn:aws:iam::aws:policy/ReadOnlyAccess"])
    role = role_of(
        withheld({"Role": resource}, "Role", ("ManagedPolicyArns",), not_collected()), "Role"
    )
    filed = reasons_by_label(role)
    assert filed
    assert all(reasons == [WHY.NOT_COLLECTED] for reasons in filed.values()), filed


# -- the call in _boundary --------------------------------------------------------------------


def test_a_boundary_held_by_a_policy_not_collected_is_filed_once() -> None:
    resources = {
        "Role": cfn_role(PermissionsBoundary={"Ref": "Cap"}),
        "Cap": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {"PolicyDocument": ALLOW}},
    }
    graph = withheld(resources, "Cap", ("PolicyDocument",), not_collected())
    role = role_of(graph)
    filed = reasons_by_label(role)
    assert filed
    assert all(reasons == [WHY.NOT_COLLECTED] for reasons in filed.values()), filed
    assert WHY.BOUNDARY_OPAQUE not in {gap.reason for gap in role.not_evaluable}


def test_a_boundary_not_collected_is_filed_once_and_its_record_says_so() -> None:
    resource = cfn_role(PermissionsBoundary="arn:aws:iam::123456789012:policy/cap")
    graph = withheld({"Role": resource}, "Role", ("PermissionsBoundary",), not_collected())
    role = role_of(graph)
    assert role.boundary is not None
    assert role.boundary.not_collected == MISSING
    assert all(gap.reason is WHY.NOT_COLLECTED for gap in role.not_evaluable)


# -- the call in _own_part --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("slot", "path"),
    [
        (access_paths._TRUST, ("AssumeRolePolicyDocument",)),
        (access_paths._IDENTITY, ("Policies", 0, "PolicyDocument")),
        (access_paths._BOUNDARY, ("PermissionsBoundary",)),
    ],
)
def test_the_analysis_files_a_policy_not_collected_as_the_assembly_does(
    slot: str, path: tuple[str | int, ...]
) -> None:
    resource = cfn_role(
        Policies=[{"PolicyName": "p", "PolicyDocument": ALLOW}],
        PermissionsBoundary="arn:aws:iam::123456789012:policy/cap",
    )
    role = role_of(withheld({"Role": resource}, "Role", path, not_collected()))
    policy = {
        access_paths._TRUST: role.trust,
        access_paths._IDENTITY: role.identity[0] if role.identity else None,
        access_paths._BOUNDARY: role.boundary,
    }[slot]
    assert policy is not None and policy.not_collected
    part = access_paths._own_part(role, slot, policy)
    assert part.reason is WHY.NOT_COLLECTED
    assert part.replaces is not None and part.replaces.kind is NotEvaluableKind.ROLE
    assert part.replaces in role.not_evaluable


def test_a_policy_that_was_collected_and_cannot_be_read_is_filed_as_before() -> None:
    resource = cfn_role(Policies=[{"PolicyName": "p", "PolicyDocument": "this is not json"}])
    role = role_of(
        withheld({"Role": resource}, "Role", ("AssumeRolePolicyDocument",), not_collected())
    )
    by_reason = {gap.reason for gap in role.not_evaluable}
    assert by_reason == {WHY.NOT_COLLECTED, WHY.POLICY_UNREADABLE}
    (unreadable,) = [policy for policy in role.identity if policy.stated]
    part = access_paths._own_part(role, access_paths._IDENTITY, unreadable)
    assert part.reason is WHY.POLICY_UNREADABLE


# -- Z-3: the record, wherever it is built ------------------------------------------------------


def test_the_record_built_for_a_list_not_collected_says_so() -> None:
    resource = cfn_role(Policies=[{"PolicyName": "p", "PolicyDocument": ALLOW}])
    graph = withheld({"Role": resource}, "Role", ("Policies",), not_collected())
    role = role_of(graph)
    unread = [policy for policy in role.identity if policy.label.endswith("Policies")]
    assert unread and all(policy.not_collected == MISSING for policy in unread)


def test_the_record_built_for_a_policy_that_was_read_says_nothing_was_not_collected() -> None:
    graph = withheld({"Role": cfn_role()}, "Role", ("AssumeRolePolicyDocument",), not_collected())
    role = role_of(graph)
    assert role.trust.not_collected == MISSING
    other = only_scope(
        InfraGraph.from_parsed(
            CloudFormationParser(resolve=True).parse(
                {
                    "Resources": {
                        "Role": cfn_role(Policies=[{"PolicyName": "p", "PolicyDocument": ALLOW}])
                    }
                }
            )
        )
    )
    assert not role_of(other).trust.not_collected


def test_the_record_built_for_a_managed_policy_arn_not_collected_says_so() -> None:
    resource = cfn_role(ManagedPolicyArns=["arn:aws:iam::aws:policy/ReadOnlyAccess"])
    graph = withheld({"Role": resource}, "Role", ("ManagedPolicyArns", 0), not_collected())
    role = role_of(graph)
    unread = [policy for policy in role.identity if policy.label.endswith("ManagedPolicyArns.0")]
    assert unread and all(policy.not_collected == MISSING for policy in unread)
    filed = reasons_by_label(role)
    assert all(reasons == [WHY.NOT_COLLECTED] for reasons in filed.values()), filed

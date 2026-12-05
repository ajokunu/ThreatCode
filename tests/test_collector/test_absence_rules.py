"""A rule that fires on the absence of something never fires on a value not collected.

Every single-resource rule that fires because a resource lacks something (a policy, a
key, logging, a VPC, a dead-letter queue, an authorizer, a policy engine) is listed
here for the resource kinds the converter writes. For each one whose value the
collector reads, a snapshot in which exactly that value was withheld writes it unknown
in the plan and does not fire the rule; for each one whose value the collector never
reads, the plan marks the attribute unknown.

A rule on a plain attribute (``not_exists``, ``is_empty``) is decided by the rule
matcher, which leaves a condition on a value not collected undecided and fires a rule
only on a true condition (``engine/rules/matcher.py``, ``tests/test_engine``); the
converter's side, the unknown mark, is held here as well. That holds for an attribute
the provider's schema does not have, as the rotation of a secret, which the converter
marks all the same (``convert.OUTSIDE_THE_SCHEMA``).
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.test_collector import snapshot_cases as cases
from tests.test_collector.test_convert import facts_of
from threatcode.agentcore.collector import convert as converter
from threatcode.agentcore.collector.allowlist import ALLOWLIST
from threatcode.agentcore.collector.convert import UNKNOWN, convert
from threatcode.agentcore.collector.snapshot import Page, load_snapshot
from threatcode.engine.hybrid import HybridEngine
from threatcode.engine.rules.loader import deprecated_rule_ids, load_builtin_rules
from threatcode.engine.rules.matcher import Tri, evaluate_condition_tri
from threatcode.ir.enrich import DERIVED, unknown_facts
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone
from threatcode.parsers import detect_and_parse
from threatcode.parsers.base import Evidence
from threatcode.values import Unknown as UnknownValue
from threatcode.values import is_unknown

Json = dict[str, Any]

_AC = "bedrock-agentcore-control"
_MEMORY_ID = "nOtEs12345"
_MEMORY_ARN = f"arn:aws:bedrock-agentcore:{cases.REGION}:123456789012:memory/{_MEMORY_ID}"


def _add_memory(data: Json) -> None:
    """A memory with no customer managed key, as ListMemories and GetMemory answer it."""
    for call in data["calls"]:
        if call["operation"] == "ListMemories":
            call["result"]["pages"][0]["data"]["memories"] = [
                {"id": _MEMORY_ID, "arn": _MEMORY_ARN}
            ]
    data["calls"].append(
        {
            "service": _AC,
            "operation": "GetMemory",
            "parameters": {"memoryId": _MEMORY_ID},
            "result": {
                "outcome": "ok",
                "pages": [
                    {
                        "data": {"memory": {"id": _MEMORY_ID, "arn": _MEMORY_ARN, "name": "notes"}},
                        "withheld": [],
                    }
                ],
            },
        }
    )


@dataclass(frozen=True)
class Withheld:
    """A rule, the resource it fires on in the complete snapshot, and the one value whose
    withholding must leave it unfired."""

    rule: str
    case: str
    service: str
    operation: str
    path: str
    """The withheld path of the first page of the operation's first answer."""
    address: str
    attribute: str
    """The attribute of the plan that is unknown once the value is withheld."""
    setup: Callable[[Json], None] | None = None

    @property
    def name(self) -> str:
        return f"{self.rule}:{self.operation}:{self.path}"


GATEWAY = "aws_bedrockagentcore_gateway.tools_gateway"
WITHHELD: tuple[Withheld, ...] = (
    Withheld(
        "SM_NO_RESOURCE_POLICY",
        "lambda_target_modify",
        "secretsmanager",
        "GetResourcePolicy",
        "ResourcePolicy",
        "aws_secretsmanager_secret.shop_orders_database",
        "policy",
    ),
    Withheld(
        "SM_NO_KMS_KEY",
        "deployed_stack",
        "secretsmanager",
        "ListSecrets",
        "SecretList[0].KmsKeyId",
        "aws_secretsmanager_secret.finance_ledger_credentials",
        "kms_key_id",
    ),
    Withheld(
        "AGENTCORE_GATEWAY_NO_AUTH",
        "anonymous_gateway",
        _AC,
        "GetGateway",
        "authorizerType",
        GATEWAY,
        "authorizer_type",
    ),
    Withheld(
        "AGENTCORE_GATEWAY_NO_POLICY_ENGINE",
        "anonymous_gateway",
        _AC,
        "GetGateway",
        "policyEngineConfiguration",
        GATEWAY,
        "policy_engine_configuration",
    ),
    Withheld(
        "AGENTCORE_GATEWAY_NO_CMK",
        "anonymous_gateway",
        _AC,
        "GetGateway",
        "kmsKeyArn",
        GATEWAY,
        "kms_key_arn",
    ),
    Withheld(
        "AGENTCORE_MEMORY_NO_CMK",
        "anonymous_gateway",
        _AC,
        "GetMemory",
        "memory.encryptionKeyArn",
        f"aws_bedrockagentcore_memory.{_MEMORY_ID}",
        "encryption_key_arn",
        setup=_add_memory,
    ),
)

NEVER_READ: tuple[tuple[str, str, str, str], ...] = (
    ("LAMBDA_NO_VPC", "lambda_target_modify", "aws_lambda_function.order_lookup", "vpc_config"),
    (
        "LAMBDA_NO_DLQ",
        "lambda_target_modify",
        "aws_lambda_function.order_lookup",
        "dead_letter_config",
    ),
    (
        "S3_NO_ENCRYPTION",
        "resource_policy_deny",
        "aws_s3_bucket.agentcore_fixture_reports",
        "server_side_encryption_configuration",
    ),
    (
        "S3_NO_VERSIONING",
        "resource_policy_deny",
        "aws_s3_bucket.agentcore_fixture_reports",
        "versioning",
    ),
    ("S3_NO_LOGGING", "resource_policy_deny", "aws_s3_bucket.agentcore_fixture_reports", "logging"),
    (
        "DYNAMODB_NO_ENCRYPTION",
        "resource_policy_deny",
        "aws_dynamodb_table.orders",
        "server_side_encryption",
    ),
    (
        "DYNAMODB_NO_PITR",
        "resource_policy_deny",
        "aws_dynamodb_table.orders",
        "point_in_time_recovery",
    ),
    (
        "DYNAMODB_NO_AUTOSCALING",
        "resource_policy_deny",
        "aws_dynamodb_table.orders",
        "billing_mode",
    ),
    (
        "SM_NO_ROTATION",
        "deployed_stack",
        "aws_secretsmanager_secret.finance_ledger_credentials",
        "rotation_rules",
    ),
)
"""Rules on a setting the collector never reads (no call of the allowlist returns it):
the rule, a case, the resource, the attribute the rule reads."""


def _fixture(case: str) -> Json:
    data: Json = json.loads(cases.path_of(case).read_text(encoding="utf-8"))
    return data


def _withhold(data: Json, service: str, operation: str, path: str) -> Json:
    """``data`` with ``path`` withheld in the first page of the first answer of the
    operation: its value, where the page holds one, removed and the path listed."""
    data = copy.deepcopy(data)
    call = next(
        call
        for call in data["calls"]
        if call["service"] == service
        and call["operation"] == operation
        and call["result"]["outcome"] == "ok"
    )
    page = call["result"]["pages"][0]
    *heads, last = re.findall(r"[^.\[\]]+|\[[0-9]+\]", path)
    current: Any = page["data"]
    for part in heads:
        current = current[int(part[1:-1])] if part.startswith("[") else current[part]
    assert not last.startswith("["), path
    current.pop(last, None)
    page["withheld"] = sorted({*page["withheld"], path})
    return data


def _scan(data: Json, tmp_path: Path) -> set[tuple[str, str]]:
    path = tmp_path / f"snapshot-{len(list(tmp_path.iterdir()))}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    report = HybridEngine().analyze(InfraGraph.from_parsed(detect_and_parse(path)), input_file="s")
    return {(threat.rule_id, threat.resource_address) for threat in report.threats}


def _change(data: Json, address: str) -> Json:
    plan = convert(load_snapshot(json.dumps(data).encode())).plan
    resource_changes: list[Json] = plan["resource_changes"]  # type: ignore[assignment]
    return next(change for change in resource_changes if change["address"] == address)


def _prepared(case: Withheld) -> Json:
    data = _fixture(case.case)
    if case.setup is not None:
        case.setup(data)
    return data


# 1.0.0 removed SM_NO_RESOURCE_POLICY (secrets_manager.yml, deprecated_ids): a secret without a
# resource policy is the safest default, so the rule fired on every secret not opened up. Its
# case stays for the converter's side: the withheld policy is unknown in the plan
_REMOVED: frozenset[str] = frozenset({"SM_NO_RESOURCE_POLICY"})
_FIRING = tuple(case for case in WITHHELD if case.rule not in _REMOVED)


def test_the_rules_left_out_are_those_1_0_0_removed() -> None:
    assert _REMOVED <= deprecated_rule_ids()
    assert not _REMOVED & {rule.id for rule in load_builtin_rules()}


@pytest.mark.parametrize("case", _FIRING, ids=[case.name for case in _FIRING])
def test_the_rule_fires_on_the_complete_snapshot(case: Withheld, tmp_path: Path) -> None:
    assert (case.rule, case.address) in _scan(_prepared(case), tmp_path)


@pytest.mark.parametrize("case", WITHHELD, ids=[case.name for case in WITHHELD])
def test_the_withheld_value_is_unknown_in_the_plan(case: Withheld) -> None:
    data = _withhold(_prepared(case), case.service, case.operation, case.path)
    change = _change(data, case.address)["change"]
    assert case.attribute not in change["after"], change["after"].get(case.attribute)
    assert change["after_unknown"][case.attribute] is True


@pytest.mark.parametrize("case", WITHHELD, ids=[case.name for case in WITHHELD])
def test_a_withheld_value_does_not_fire_the_rule(case: Withheld, tmp_path: Path) -> None:
    data = _withhold(_prepared(case), case.service, case.operation, case.path)
    assert (case.rule, case.address) not in _scan(data, tmp_path)


def test_a_withheld_trust_policy_leaves_its_source_condition_unknown() -> None:
    """AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION fires on a definite false only."""
    data = _withhold(
        _fixture("anonymous_gateway"),
        "iam",
        "GetAccountAuthorizationDetails",
        "RoleDetailList[0].AssumeRolePolicyDocument",
    )
    plan = convert(load_snapshot(json.dumps(data).encode())).plan
    assert facts_of(plan, "aws_iam_role.tools_gateway")["trust_has_source_condition"] == "unknown"


@pytest.mark.parametrize(
    ("rule", "case", "address", "attribute"), NEVER_READ, ids=[row[0] for row in NEVER_READ]
)
def test_a_setting_the_collector_never_reads_is_unknown_in_the_plan(
    rule: str, case: str, address: str, attribute: str
) -> None:
    change = _change(_fixture(case), address)["change"]
    assert attribute not in change["after"], rule
    assert change["after_unknown"][attribute] is True, rule


@pytest.mark.parametrize(
    ("rule", "case", "address", "attribute"), NEVER_READ, ids=[row[0] for row in NEVER_READ]
)
def test_a_setting_the_collector_never_reads_does_not_fire_the_rule(
    rule: str, case: str, address: str, attribute: str, tmp_path: Path
) -> None:
    assert (rule, address) not in _scan(_fixture(case), tmp_path)


# -- The one reader ------------------------------------------------------------------------------


def _gateway(data: Json, withheld: tuple[str, ...] = ()) -> Any:
    view = converter._View.of(
        Page(data=data, withheld=withheld), ALLOWLIST[(_AC, "GetGateway")].tree
    )
    assert view is not None
    return view


def test_a_member_the_keep_list_does_not_hold_is_never_read() -> None:
    """The answer holds no value of it either way: reading it as none would be a stand-in."""
    view = _gateway({"gatewayId": "g", "description": "dropped"})
    for read in (view.value, view.text, view.present, view.child, view.items, view.texts):
        with pytest.raises(AssertionError, match="not on the keep-list"):
            read("description")


def test_a_withheld_structure_or_list_is_unknown_and_one_aws_answered_none_of_is_none() -> None:
    withheld = _gateway({}, ("policyEngineConfiguration", "authorizerType"))
    assert withheld.child("policyEngineConfiguration") is UNKNOWN
    assert withheld.text("authorizerType") is UNKNOWN
    answered = _gateway({})
    assert answered.child("policyEngineConfiguration") is None
    assert answered.text("authorizerType") is None
    iam = converter._View.of(
        Page(
            data={"RoleDetailList": [{"RoleName": "r"}]},
            withheld=("RoleDetailList[0].RolePolicyList",),
        ),
        ALLOWLIST[("iam", "GetAccountAuthorizationDetails")].tree,
    )
    assert iam is not None
    items = iam.items("RoleDetailList")
    assert isinstance(items, list) and items[0] is not None
    assert items[0].items("RolePolicyList") is UNKNOWN
    assert items[0].items("AttachedManagedPolicies") == []


def _billing_runtime(data: Json) -> Json:
    page: Json = next(
        call
        for call in data["calls"]
        if call["operation"] == "GetAgentRuntime"
        and call["parameters"]["agentRuntimeId"].startswith("billing_agent")
    )["result"]["pages"][0]
    return page


def _image_pulls(data: Json, tmp_path: Path) -> list[tuple[str, str, str]]:
    path = tmp_path / "artifact.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    parsed = detect_and_parse(path)
    report = HybridEngine().analyze(InfraGraph.from_parsed(parsed), input_file=str(path))
    assert not parsed.resolution.gaps
    return sorted(
        (
            threat.severity.value,
            threat.agent_path.certainty.value,
            threat.agent_path.hops[-1].destination,
        )
        for threat in report.threats
        if threat.agent_path is not None
        and threat.rule_id == "AGENTCORE_PATH_IMAGE_PULL"
        and threat.agent_path.hops[0].source.endswith("billing_agent")
    )


def test_an_artifact_aws_answered_none_of_is_none_and_one_withheld_is_unknown(
    tmp_path: Path,
) -> None:
    """Review V4b (J-4): an artifact AWS answered none of (an optional member of
    GetAgentRuntime) was written as unknown, so the definite path to the image of the
    other agent became conditional, with a sentence that the container URI was not
    collected. Absent is absent: the runtime runs no image the answer names, both
    repositories are another's, and both paths are definite. A withheld artifact is
    unknown as before."""
    data: Json = json.loads(cases.path_of("shared_wildcard_role").read_text(encoding="utf-8"))
    whole = _image_pulls(data, tmp_path)
    assert whole == [("medium", "definite", "aws_ecr_repository.agents_support")]
    page = _billing_runtime(data)
    del page["data"]["agentRuntimeArtifact"]
    plan = convert(load_snapshot(json.dumps(data).encode())).plan
    (billing,) = [
        change["change"]
        for change in plan["resource_changes"]  # type: ignore[union-attr]
        if change["address"] == "aws_bedrockagentcore_agent_runtime.billing_agent"
    ]
    assert billing["after"].get("agent_runtime_artifact") == []
    assert "agent_runtime_artifact" not in billing["after_unknown"]
    assert _image_pulls(data, tmp_path) == [
        ("medium", "definite", "aws_ecr_repository.agents_billing"),
        ("medium", "definite", "aws_ecr_repository.agents_support"),
    ]
    page["withheld"] = ["agentRuntimeArtifact"]
    withheld = convert(load_snapshot(json.dumps(data).encode()))
    (billing,) = [
        change["change"]
        for change in withheld.plan["resource_changes"]  # type: ignore[union-attr]
        if change["address"] == "aws_bedrockagentcore_agent_runtime.billing_agent"
    ]
    assert billing["after_unknown"]["agent_runtime_artifact"] is True


def test_a_live_version_aws_answered_none_of_is_none() -> None:
    """An endpoint names the version it serves in ``liveVersion``, an optional member: when
    AWS answers none, the endpoint's version is none, not unknown (review V4b, J-4)."""
    data: Json = json.loads(cases.path_of("deployed_stack").read_text(encoding="utf-8"))
    listing = next(c for c in data["calls"] if c["operation"] == "ListAgentRuntimeEndpoints")
    del listing["result"]["pages"][0]["data"]["runtimeEndpoints"][0]["liveVersion"]
    data["calls"] = [
        call
        for call in data["calls"]
        if not (
            call["operation"] == "GetAgentRuntime"
            and call["parameters"]["agentRuntimeId"] == listing["parameters"]["agentRuntimeId"]
        )
    ]
    data["calls"].append(
        {
            "service": _AC,
            "operation": "GetAgentRuntime",
            "parameters": {"agentRuntimeId": listing["parameters"]["agentRuntimeId"]},
            "result": {"outcome": "not_made", "reason": "version_unknown"},
        }
    )
    plan = convert(load_snapshot(json.dumps(data).encode())).plan
    (endpoint,) = [
        change["change"]
        for change in plan["resource_changes"]  # type: ignore[union-attr]
        if change["address"] == "aws_bedrockagentcore_agent_runtime_endpoint.ledger_agent__DEFAULT"
    ]
    assert "agent_runtime_version" in endpoint["after"]
    assert endpoint["after"]["agent_runtime_version"] is None
    assert "agent_runtime_version" not in endpoint["after_unknown"]


# -- What 1.0.0's matcher and enrichment conclude on a snapshot --------------------------------
#
# A snapshot states null where AWS answered none and holds nothing of what the collector does
# not read. On its nodes (evidence ``deployed``) the matcher decides a condition on a stated null
# and leaves one on an absent key undecided, and enrichment concludes only from what is held:
# what a configuration would take for the provider's default is unknown there. On ``config``
# evidence both are 1.0.0's.

_ABSENT = {"kms_key_id": {"not_exists": True}}


@pytest.mark.parametrize(
    ("evidence", "properties", "expected"),
    [
        ("deployed", {"kms_key_id": None}, Tri.TRUE),
        ("deployed", {}, Tri.UNKNOWN),
        ("deployed", {"kms_key_id": UnknownValue()}, Tri.UNKNOWN),
        ("config", {"kms_key_id": None}, Tri.TRUE),
        ("config", {}, Tri.TRUE),
        ("design", {"kms_key_id": None}, Tri.UNKNOWN),
        ("design", {}, Tri.UNKNOWN),
    ],
)
def test_the_matcher_decides_a_stated_null_and_not_an_absent_key(
    evidence: Evidence, properties: Json, expected: Tri
) -> None:
    node = InfraNode(
        "aws_secretsmanager_secret.s",
        "aws_secretsmanager_secret",
        "s",
        NodeCategory.SECRET,
        TrustZone.DATA,
        properties=properties,
        evidence=evidence,
    )
    assert evaluate_condition_tri(_ABSENT, node) is expected


def test_a_member_of_a_stated_null_is_decided_and_one_past_a_list_is_not() -> None:
    def tri(properties: Json, path: str) -> Tri:
        node = InfraNode(
            "aws_s3_bucket.b",
            "aws_s3_bucket",
            "b",
            NodeCategory.STORAGE,
            TrustZone.DATA,
            properties=properties,
            evidence="deployed",
        )
        return evaluate_condition_tri({path: {"not_exists": True}}, node)

    assert tri({"logging": None}, "logging.target_bucket") is Tri.TRUE
    assert tri({"logging": []}, "logging.target_bucket") is Tri.TRUE
    assert tri({"logging": [{"target_bucket": "x"}]}, "logging[1].target_bucket") is Tri.UNKNOWN
    assert tri({"logging": {}}, "logging.target_bucket") is Tri.UNKNOWN


def _graph(tmp_path: Path, text: str, evidence: Evidence, **set_properties: Json) -> InfraGraph:
    """The graph of one Terraform file, its resources of ``evidence``; ``set_properties``
    puts properties on a resource by its address, as a snapshot would state them."""
    (tmp_path / "main.tf").write_text(text, encoding="utf-8")
    parsed = detect_and_parse(tmp_path / "main.tf")
    for resource in parsed.resources:
        resource.evidence = evidence
        resource.properties.update(set_properties.get(resource.address, {}))
    return InfraGraph.from_parsed(parsed)


def test_no_provider_default_fills_a_deployed_node(tmp_path: Path) -> None:
    text = 'resource "aws_kms_key" "k" {\n  description = "k"\n}\n'
    deployed = _graph(tmp_path, text, "deployed").nodes["aws_kms_key.k"]
    assert "enable_key_rotation" not in deployed.properties
    configured = _graph(tmp_path, text, "config").nodes["aws_kms_key.k"]
    assert configured.properties["enable_key_rotation"] is False


def test_a_companion_a_snapshot_never_holds_leaves_the_fact_unknown(tmp_path: Path) -> None:
    text = 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
    derived = _graph(tmp_path, text, "deployed").nodes["aws_s3_bucket.b"].properties["derived"]
    for fact in ("public_access_block", "versioning_enabled", "object_ownership"):
        assert is_unknown(derived[fact]), fact
    assert derived["policy_statements"] == []  # a snapshot states the policy on the bucket
    configured = _graph(tmp_path, text, "config").nodes["aws_s3_bucket.b"].properties["derived"]
    assert configured["public_access_block"] is None
    assert configured["versioning_enabled"] is False


def test_a_value_not_collected_is_never_a_value_the_provider_computes(tmp_path: Path) -> None:
    """On a plan a reference-less unknown bucket policy is one the provider fills when nobody
    set it, so a policy resource beside the bucket decides; on a snapshot it was not
    collected, and whether anyone may come in stays unknown."""
    text = (
        'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
        'resource "aws_s3_bucket_policy" "p" {\n  bucket = aws_s3_bucket.b.id\n'
        '  policy = jsonencode({Version = "2012-10-17", Statement = [{Effect = "Allow",\n'
        '    Principal = {AWS = "arn:aws:iam::123456789012:root"}, Action = "s3:GetObject",\n'
        '    Resource = "arn:aws:s3:::b/*"}]})\n}\n'
    )
    inline = {"aws_s3_bucket.b": {"policy": UnknownValue()}}
    deployed = _graph(tmp_path, text, "deployed", **inline).nodes["aws_s3_bucket.b"]
    assert is_unknown(deployed.properties["derived"]["allows_any_principal"])
    configured = _graph(tmp_path, text, "config", **inline).nodes["aws_s3_bucket.b"]
    assert configured.properties["derived"]["allows_any_principal"] is False


def test_a_repository_policy_not_collected_is_unknown() -> None:
    held = {"repository_policy_text": UnknownValue()}
    assert f"{DERIVED}.policy_statements" in unknown_facts(
        "aws_ecr_repository", held, evidence="deployed"
    )
    assert f"{DERIVED}.policy_statements" not in unknown_facts(
        "aws_ecr_repository", held, evidence="config"
    )


def test_the_role_of_a_function_the_snapshot_does_not_hold_is_unknown() -> None:
    """A function that runs as a role the snapshot does not hold may hold any policy; a role
    stated as null is none (the relation of 1.0.0's enrichment)."""
    facts = f"{DERIVED}.role_policy_statements"
    gone = {"role": "arn:aws:iam::123456789012:role/gone"}
    assert facts in unknown_facts("aws_lambda_function", gone, evidence="deployed")
    assert facts not in unknown_facts("aws_lambda_function", {"role": None}, evidence="deployed")

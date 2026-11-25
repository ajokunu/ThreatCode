"""The node budget of the converter: its cost, and the order in which it keeps resources.

A snapshot can hold more resources than one scan takes (``ir.graph.MAX_NODES``). The
converter then keeps first the agents, the roles their configuration leads to and what
those roles' policies name by text, then the rest in a stable order
(``convert._Converter.within_budget``).

Review V1 (W-1) found that the question "does a collected policy name this resource by
text" was answered with a set of every prefix of every policy string before each ``/``,
which grows with the square of a string's length: a policy of 20 KB, AWS's own limit,
cost about 110 MB, and a hand-written snapshot with one string of 262 KB about 17 GB.
The tests here measure the memory of a conversion with ``tracemalloc`` and count what
the index holds, on inputs small enough that the old code fails them in well under a
second and a few hundred megabytes.
"""

from __future__ import annotations

import json
import random
import tracemalloc
from collections.abc import Callable
from typing import Any

import pytest

from tests.test_collector import snapshot_cases as cases
from threatcode.agentcore.collector import convert as converter
from threatcode.agentcore.collector.allowlist import spec_for
from threatcode.agentcore.collector.convert import PolicyTexts, convert
from threatcode.agentcore.collector.snapshot import load_snapshot
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.parsers.agentcore_snapshot import AgentCoreSnapshotParser

Json = dict[str, Any]
MARGIN = 50 * 1024 * 1024
"""What a conversion may use beyond the size of the snapshot it converts."""
SECRET = f"arn:aws:secretsmanager:{cases.REGION}:{cases.ACCOUNT}:secret:"


def _old_prefixes(texts: list[str]) -> frozenset[str]:
    """The definition the index replaces: every text and each of its parts before a ``/``."""
    heads = {text[:index] for text in texts for index, part in enumerate(text) if part == "/"}
    return frozenset(set(texts) | heads)


def test_the_index_answers_as_the_set_of_prefixes_did() -> None:
    """``PolicyTexts.names`` is the old membership test, on random texts and ARNs."""
    generator = random.Random(20261125)
    alphabet = "ab/:*-"
    for _ in range(300):
        texts = [
            "".join(generator.choice(alphabet) for _ in range(generator.randint(0, 9)))
            for _ in range(generator.randint(0, 6))
        ]
        old = _old_prefixes(texts)
        index = PolicyTexts(texts)
        for _ in range(20):
            arn = "".join(generator.choice(alphabet) for _ in range(generator.randint(0, 6)))
            assert index.names(arn) is (arn in old), (texts, arn)


def _policy(resource: str) -> Json:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": resource}],
    }


def with_secret_policies(count: int, length: int) -> bytes:
    """``deployed_stack`` with ``count`` more secrets, each with a resource policy whose
    resource is a path of ``length`` characters made of ``/a``, each its own from the
    first character on, so that no two share a prefix."""
    snapshot: Json = json.loads(cases.path_of("deployed_stack").read_text())
    names = [f"s{index:03d}-AbCdEf" for index in range(count)]
    for call in snapshot["calls"]:
        if call["operation"] == "ListSecrets":
            call["result"]["pages"][0]["data"]["SecretList"] += [
                {"ARN": f"{SECRET}{name}", "Name": name[:-7]} for name in names
            ]
    for index, name in enumerate(names):
        resource = f"arn:aws:s3:::b{index:03d}" + "/a" * (length // 2)
        snapshot["calls"].append(
            {
                "service": "secretsmanager",
                "operation": "GetResourcePolicy",
                "parameters": {"SecretId": f"{SECRET}{name}"},
                "result": {
                    "outcome": "ok",
                    "pages": [
                        {
                            "data": {"ARN": f"{SECRET}{name}", "ResourcePolicy": _policy(resource)},
                            "withheld": [],
                        }
                    ],
                },
            }
        )
    return json.dumps(snapshot).encode()


def _peak(work: Callable[[], object]) -> int:
    tracemalloc.start()
    try:
        work()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def _over_budget(monkeypatch: pytest.MonkeyPatch, raw: bytes) -> None:
    total = len(convert(load_snapshot(raw)).plan["resource_changes"])  # type: ignore[arg-type]
    monkeypatch.setattr(converter, "NODE_BUDGET", total - 1)


def test_the_index_of_the_budget_holds_each_text_once_and_none_of_its_parts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Four policies of 16,000 characters with a slash every second one: the index holds
    the texts of the documents, not the 32,000 parts before their slashes, and the
    conversion stays within the margin (the old code needed about 260 MB for this)."""
    raw = with_secret_policies(4, 16_000)
    _over_budget(monkeypatch, raw)
    snapshot = load_snapshot(raw)
    seen: list[int] = []
    original = converter._policy_texts

    def counted(instances: Any) -> Any:
        found = original(instances)
        seen.append(len(found))
        return found

    monkeypatch.setattr(converter, "_policy_texts", counted)
    peak = _peak(lambda: convert(snapshot))
    assert seen and seen[0] < 100, seen
    assert peak < len(raw) + MARGIN, peak


@pytest.mark.parametrize(
    ("count", "length"),
    [
        pytest.param(20, 19_600, id="twenty-policies-at-the-limit-of-AWS"),
        pytest.param(1, 262_000, id="one-string-at-the-limit-of-the-loader"),
    ],
)
def test_a_conversion_over_the_budget_uses_memory_linear_in_the_snapshot(
    monkeypatch: pytest.MonkeyPatch, count: int, length: int
) -> None:
    """The reviewer's cases at their full size, read and scanned through the parser: the
    old code needed about 2.5 GB and 17 GB. A guard on a small input first, so that a
    return of the old code fails here at once instead of taking the machine's memory."""
    probe = [
        converter._Instance(
            "aws_iam_policy", "probe", {"policy": json.dumps(_policy("x" + "/a" * 200))}
        )
    ]
    assert len(converter._policy_texts(probe)) < 10
    raw = with_secret_policies(count, length)
    _over_budget(monkeypatch, raw)
    peak = _peak(lambda: AgentCoreSnapshotParser().parse(raw))
    assert peak < len(raw) + MARGIN, peak


# -- W-4: the order of the budget ----------------------------------------------------------


def _flooded(kind: str, count: int) -> bytes:
    """``lambda_target_modify`` with ``count`` more tables (a kind that sorts before
    ``aws_iam_role``) or secrets (one that sorts after), none of which any policy names."""
    snapshot: Json = json.loads(cases.path_of("lambda_target_modify").read_text())
    added: list[Json] = []
    if kind == "tables":
        names = [f"flood_{index:03d}" for index in range(count)]
        spec = spec_for("dynamodb", "GetResourcePolicy")
        for call in snapshot["calls"]:
            if call["operation"] == "ListTables":
                call["result"]["pages"][0]["data"]["TableNames"] += names
        arn = f"arn:aws:dynamodb:{cases.REGION}:{cases.ACCOUNT}:table/"
        added = [
            {
                "service": "dynamodb",
                "operation": "GetResourcePolicy",
                "parameters": {"ResourceArn": f"{arn}{name}"},
                "result": {"outcome": "absent", "code": sorted(spec.absent_codes)[0]},
            }
            for name in names
        ]
    else:
        names = [f"flood{index:03d}-AbCdEf" for index in range(count)]
        for call in snapshot["calls"]:
            if call["operation"] == "ListSecrets":
                call["result"]["pages"][0]["data"]["SecretList"] += [
                    {"ARN": f"{SECRET}{name}", "Name": name[:-7]} for name in names
                ]
        added = [
            {
                "service": "secretsmanager",
                "operation": "GetResourcePolicy",
                "parameters": {"SecretId": f"{SECRET}{name}"},
                "result": {"outcome": "ok", "pages": [{"data": {"ARN": f"{SECRET}{name}"}}]},
            }
            for name in names
        ]
    snapshot["calls"] += added
    return json.dumps(snapshot).encode()


def _function_path(raw: bytes) -> tuple[set[str], list[tuple[str, str]]]:
    """The roles of the converted plan, and each definite path through the function."""
    parsed = AgentCoreSnapshotParser().parse(raw)
    report = HybridEngine().analyze(InfraGraph.from_parsed(parsed), input_file="flood")
    roles = {
        str(resource.properties.get("arn"))
        for resource in parsed.resources
        if resource.resource_type == "aws_iam_role"
    }
    paths = [
        (threat.rule_id, threat.path.certainty.value)
        for threat in report.threats
        if threat.path is not None
        and any("aws_lambda_function" in hop.destination for hop in threat.path.hops)
    ]
    return roles, paths


@pytest.mark.parametrize("kind", ["tables", "secrets"])
def test_a_flood_keeps_the_role_of_the_function_a_gateway_target_names(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """Review V1 (W-4): a flood of tables, which sort before the roles, or of secrets,
    which sort after them, never pushes out the role of the Lambda function a gateway
    target names, nor the definite path through that function."""
    whole = convert(load_snapshot(cases.path_of("lambda_target_modify").read_bytes()))
    function_role = next(
        change["change"]["after"]["role"]
        for change in whole.plan["resource_changes"]  # type: ignore[union-attr]
        if change["type"] == "aws_lambda_function"
    )
    roles_before, paths_before = _function_path(cases.path_of("lambda_target_modify").read_bytes())
    assert function_role in roles_before
    assert ("AGENTCORE_PATH_SECRETS_READ", "definite") in paths_before
    raw = _flooded(kind, 60)
    monkeypatch.setattr(
        converter,
        "NODE_BUDGET",
        len(whole.plan["resource_changes"]),  # type: ignore[arg-type]
    )
    converted = convert(load_snapshot(raw))
    assert [gap for gap in converted.gaps if "more resources than one scan takes" in gap.sentence]
    roles, paths = _function_path(raw)
    assert function_role in roles
    assert ("AGENTCORE_PATH_SECRETS_READ", "definite") in paths

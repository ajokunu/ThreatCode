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
    snapshot: Json = json.loads(cases.path_of("deployed_stack").read_text(encoding="utf-8"))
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
    snapshot: Json = json.loads(cases.path_of("lambda_target_modify").read_text(encoding="utf-8"))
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
        (threat.rule_id, threat.agent_path.certainty.value)
        for threat in report.threats
        if threat.agent_path is not None
        and any("aws_lambda_function" in hop.destination for hop in threat.agent_path.hops)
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


# -- C-1: the first tier holds the agents, not every AgentCore resource --------------------


def _with_flood(kind: str, count: int, case: str = "lambda_target_modify") -> bytes:
    """``lambda_target_modify`` with ``count`` more resources of an AgentCore kind that is
    no agent: workload identities, memories or credential providers."""
    snapshot: Json = json.loads(cases.path_of(case).read_text(encoding="utf-8"))
    arn = f"arn:aws:bedrock-agentcore:{cases.REGION}:{cases.ACCOUNT}:"
    added: list[Json] = []
    for index in range(count):
        name = f"flood_{index:03d}"
        if kind == "memories":
            memory_id = f"{name}-AbCdEf1234"
            added.append(
                {
                    "service": "bedrock-agentcore-control",
                    "operation": "GetMemory",
                    "parameters": {"memoryId": memory_id},
                    "result": {
                        "outcome": "ok",
                        "pages": [
                            {
                                "data": {
                                    "memory": {
                                        "arn": f"{arn}memory/{memory_id}",
                                        "id": memory_id,
                                        "name": name,
                                        "status": "ACTIVE",
                                    }
                                },
                                "withheld": [],
                            }
                        ],
                    },
                }
            )
    for call in snapshot["calls"]:
        operation = call["operation"]
        data = call["result"]["pages"][0]["data"] if call["result"].get("pages") else None
        if kind == "memories" and operation == "ListMemories" and data is not None:
            data["memories"] += [
                {
                    "arn": f"{arn}memory/flood_{i:03d}-AbCdEf1234",
                    "id": f"flood_{i:03d}-AbCdEf1234",
                    "status": "ACTIVE",
                }
                for i in range(count)
            ]
        if kind == "workload identities" and operation == "ListWorkloadIdentities":
            assert data is not None
            data["workloadIdentities"] += [
                {"name": f"flood_{i:03d}", "workloadIdentityArn": f"{arn}workload-identity/f{i}"}
                for i in range(count)
            ]
        if kind == "credential providers" and operation == "ListApiKeyCredentialProviders":
            assert data is not None
            data["credentialProviders"] += [
                {
                    "name": f"flood_{i:03d}",
                    "credentialProviderArn": f"{arn}token-vault/default/apikey/f{i}",
                }
                for i in range(count)
            ]
    snapshot["calls"] += added
    return json.dumps(snapshot).encode()


@pytest.mark.parametrize("kind", ["workload identities", "memories", "credential providers"])
def test_a_flood_of_a_kind_that_is_no_agent_keeps_the_roles_the_function_and_the_path(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """Review V3 (W-4): 60 resources of an AgentCore kind that is no agent pushed out the
    three roles, the function and the secret, and the definite path through them."""
    original = cases.path_of("lambda_target_modify").read_bytes()
    whole = convert(load_snapshot(original))
    raw = _with_flood(kind, 60)
    flooded = convert(load_snapshot(raw))
    monkeypatch.setattr(
        converter,
        "NODE_BUDGET",
        len(whole.plan["resource_changes"]),  # type: ignore[arg-type]
    )
    roles_before, paths_before = _function_path(original)
    assert len(roles_before) == 3
    assert ("AGENTCORE_PATH_SECRETS_READ", "definite") in paths_before
    assert len(flooded.plan["resource_changes"]) > len(whole.plan["resource_changes"])  # type: ignore[arg-type]
    converted = convert(load_snapshot(raw))
    gaps = [gap for gap in converted.gaps if "more resources than one scan takes" in gap.sentence]
    assert gaps
    assert "after the agents, what belongs to them, the functions" in gaps[0].sentence
    kept = {
        change["type"]
        for change in converted.plan["resource_changes"]  # type: ignore[union-attr]
    }
    assert {"aws_lambda_function", "aws_secretsmanager_secret"} <= kept
    roles, paths = _function_path(raw)
    assert roles >= roles_before
    assert ("AGENTCORE_PATH_SECRETS_READ", "definite") in paths


def test_what_belongs_to_an_agent_is_kept_before_a_flood_of_a_kind_that_is_no_agent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The endpoints and resource policies of the runtimes of ``deployed_stack``, and the
    roles of the runtimes, are kept before 60 workload identities."""
    original = cases.path_of("deployed_stack").read_bytes()
    whole = convert(load_snapshot(original))
    monkeypatch.setattr(
        converter,
        "NODE_BUDGET",
        len(whole.plan["resource_changes"]),  # type: ignore[arg-type]
    )
    converted = convert(load_snapshot(_with_flood("workload identities", 60, "deployed_stack")))
    kept = [change["type"] for change in converted.plan["resource_changes"]]  # type: ignore[union-attr]
    expected = [change["type"] for change in whole.plan["resource_changes"]]  # type: ignore[union-attr]
    for kind in (
        "aws_bedrockagentcore_agent_runtime_endpoint",
        "aws_bedrockagentcore_resource_policy",
        "aws_iam_role",
    ):
        assert kept.count(kind) == expected.count(kind), kind


# -- J-3: the second tier names a resource by every identifier the analysis compares ---------

AGENTCORE = f"arn:aws:bedrock-agentcore:{cases.REGION}:{cases.ACCOUNT}:"
INTERPRETER = f"{AGENTCORE}code-interpreter-custom/reports_interpreter-Mn0pQr7St8"
BROWSER_ID = "reports_browser-Br0Ws3rAb1"
BROWSER = f"{AGENTCORE}browser-custom/{BROWSER_ID}"
INTERPRETER_ROLE = f"arn:aws:iam::{cases.ACCOUNT}:role/reports-interpreter"
SHARED_ROLE = "agents-shared-runtime"
WAREHOUSE = "aws_secretsmanager_secret.analytics_warehouse_credentials"


def _shared_statements(data: Json) -> list[Json]:
    iam = next(c for c in data["calls"] if c["operation"] == "GetAccountAuthorizationDetails")
    roles = iam["result"]["pages"][0]["data"]["RoleDetailList"]
    shared = next(role for role in roles if role["RoleName"] == SHARED_ROLE)
    statements: list[Json] = shared["RolePolicyList"][0]["PolicyDocument"]["Statement"]
    return statements


def _page(data: Json, operation: str) -> Json:
    call = next(c for c in data["calls"] if c["operation"] == operation)
    page: Json = call["result"]["pages"][0]["data"]
    return page


def _reached_through(kind: str, providers: int = 60) -> Json:
    """Review V4b's case: ``shared_wildcard_role`` with the agents' policy naming the code
    interpreter by its exact ARN, and 60 API key credential providers no policy names.
    The interpreter runs as reports-interpreter, whose policy reads the warehouse secret.
    For ``browser`` a custom browser that runs as that role takes the interpreter's place."""
    data: Json = json.loads(cases.path_of("shared_wildcard_role").read_text(encoding="utf-8"))
    statements = _shared_statements(data)
    sandbox = next(s for s in statements if s["Sid"] == "BedrockAgentCoreCodeInterpreter")
    if kind == "interpreter":
        sandbox["Resource"] = INTERPRETER
    else:
        sandbox["Action"], sandbox["Resource"] = ["bedrock-agentcore:StartBrowserSession"], BROWSER
        statements.append(
            {
                "Sid": "DriveBrowsers",
                "Effect": "Allow",
                "Action": "bedrock-agentcore:ConnectBrowserAutomationStream",
                "Resource": "*",
            }
        )
        _page(data, "ListCodeInterpreters")["codeInterpreterSummaries"] = []
        data["calls"] = [c for c in data["calls"] if c["operation"] != "GetCodeInterpreter"]
        named = {"browserId": BROWSER_ID, "browserArn": BROWSER, "name": "reports_browser"}
        _page(data, "ListBrowsers")["browserSummaries"] = [{**named, "status": "READY"}]
        got = {
            **named,
            "executionRoleArn": INTERPRETER_ROLE,
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "status": "READY",
        }
        data["calls"].append(
            {
                "service": "bedrock-agentcore-control",
                "operation": "GetBrowser",
                "parameters": {"browserId": BROWSER_ID},
                "result": {"outcome": "ok", "pages": [{"data": got, "withheld": []}]},
            }
        )
    _page(data, "ListApiKeyCredentialProviders")["credentialProviders"] += [
        {
            "name": f"flood_{i:03d}",
            "credentialProviderArn": f"{AGENTCORE}token-vault/default/apikey/f{i}",
        }
        for i in range(providers)
    ]
    return data


def _scan(data: Json) -> tuple[set[str], list[tuple[str, str, str]], list[str]]:
    """The addresses a scan holds, its secrets-read paths (severity, certainty, secret),
    and the sentences of the budget's gaps."""
    raw = json.dumps(data).encode()
    parsed = AgentCoreSnapshotParser().parse(raw)
    report = HybridEngine().analyze(InfraGraph.from_parsed(parsed), input_file="budget")
    addresses = {resource.address for resource in parsed.resources}
    paths = sorted(
        (
            threat.severity.value,
            threat.agent_path.certainty.value,
            threat.agent_path.hops[-1].destination,
        )
        for threat in report.threats
        if threat.agent_path is not None and threat.rule_id == "AGENTCORE_PATH_SECRETS_READ"
    )
    gaps = [
        gap.sentence
        for gap in parsed.resolution.gaps
        if "more resources than one scan" in gap.sentence
    ]
    return addresses, paths, gaps


TWO_HIGH_DEFINITE = [("high", "definite", WAREHOUSE)] * 2


@pytest.mark.parametrize(
    ("kind", "sandbox"),
    [
        ("interpreter", "aws_bedrockagentcore_code_interpreter.reports_interpreter"),
        ("browser", "aws_bedrockagentcore_browser.reports_browser"),
    ],
)
def test_what_an_interpreter_or_a_browser_reaches_is_kept_before_a_flood(
    monkeypatch: pytest.MonkeyPatch, kind: str, sandbox: str
) -> None:
    """Review V4b (J-3): the second tier read only an attribute named ``arn``, so the
    interpreter (``code_interpreter_arn``), its role and the secret its role reads were
    left out for seven providers nobody names, and both HIGH definite paths were gone.
    Now the sandbox, its role and the secret are kept, and so are both paths."""
    whole = _scan(_reached_through(kind, providers=0))
    assert whole[1] == TWO_HIGH_DEFINITE
    monkeypatch.setattr(converter, "NODE_BUDGET", 12)
    addresses, paths, gaps = _scan(_reached_through(kind))
    assert {sandbox, "aws_iam_role.reports_interpreter", WAREHOUSE} <= addresses
    assert paths == TWO_HIGH_DEFINITE
    assert any("api_key_credential_provider resources" in gap for gap in gaps)
    assert "what a collected policy of a role kept names by its ARN, id or name" in gaps[0]


def test_a_resource_is_named_by_its_own_identifiers_and_no_other_arn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The identifiers are those the identity table lists for its kind: another ARN a
    resource holds, such as the role a second interpreter runs as, does not name it. When
    the agents' policy names reports-interpreter (``iam:PassRole``), an interpreter that
    runs as that role stays out of the second tier, and the secret keeps its place
    (review V4b's m07, every ``*_arn`` attribute, would keep the interpreter instead)."""
    data = _reached_through("interpreter")
    _shared_statements(data).append(
        {"Sid": "Pass", "Effect": "Allow", "Action": "iam:PassRole", "Resource": INTERPRETER_ROLE}
    )
    other_id = "other_interpreter-Zz9Yy8Xx7W"
    other = f"{AGENTCORE}code-interpreter-custom/{other_id}"
    named = {
        "codeInterpreterId": other_id,
        "codeInterpreterArn": other,
        "name": "other_interpreter",
    }
    _page(data, "ListCodeInterpreters")["codeInterpreterSummaries"].append(
        {**named, "status": "READY"}
    )
    got = {
        **named,
        "executionRoleArn": INTERPRETER_ROLE,
        "networkConfiguration": {"networkMode": "SANDBOX"},
        "status": "READY",
    }
    data["calls"].append(
        {
            "service": "bedrock-agentcore-control",
            "operation": "GetCodeInterpreter",
            "parameters": {"codeInterpreterId": other_id},
            "result": {"outcome": "ok", "pages": [{"data": got, "withheld": []}]},
        }
    )
    # The agents, their endpoints and role; the interpreter and its role; the secret
    monkeypatch.setattr(converter, "NODE_BUDGET", 8)
    addresses, paths, _ = _scan(data)
    assert WAREHOUSE in addresses
    assert "aws_bedrockagentcore_code_interpreter.other_interpreter" not in addresses
    assert paths == TWO_HIGH_DEFINITE


@pytest.mark.parametrize(
    ("kind", "values", "text"),
    [
        (
            "aws_s3_bucket",
            {"bucket": "reports", "id": "reports", "arn": "arn:aws:s3:::reports"},
            "reports",
        ),
        ("aws_dynamodb_table", {"name": "orders", "arn": "arn:x:table/orders"}, "orders"),
        ("aws_iam_role", {"name": "reader", "arn": "arn:x:role/reader"}, "reader"),
        (
            "aws_bedrockagentcore_memory",
            {"id": "notes-AbCd", "arn": "arn:x:memory/n"},
            "notes-AbCd",
        ),
        (
            "aws_bedrockagentcore_code_interpreter",
            {"code_interpreter_arn": "arn:x:code-interpreter-custom/c", "code_interpreter_id": "c"},
            "arn:x:code-interpreter-custom/c/session/1",
        ),
    ],
)
def test_each_identifier_of_a_kind_names_it(kind: str, values: Json, text: str) -> None:
    """A name or an id names a resource as its ARN does, and a path under one does too; the
    attributes are the identity table's (``iam.identity.plan_identity``)."""
    instance = converter._Instance(kind, "x", values)
    assert converter._named_by(instance, PolicyTexts([text]))
    assert not converter._named_by(instance, PolicyTexts(["something else"]))
    other = converter._Instance(kind, "x", {"execution_role_arn": text, "role_arn": text})
    assert not converter._named_by(other, PolicyTexts([text]))


@pytest.mark.parametrize(
    ("budget", "said"),
    [
        pytest.param(
            3,
            ", more than the agents, what belongs to them, the functions their gateway targets "
            "name and the roles of these alone; these were left out of them, and everything "
            "after them",
            id="the-agents-alone-exceed-it",
        ),
        pytest.param(
            6,
            "; these were left out, after the agents, what belongs to them, the functions "
            "their gateway targets name and the roles of these, of what a collected policy of "
            "a role kept names by its ARN, id or name, with the role of each, and of "
            "everything after it",
            id="a-part-of-the-second-tier",
        ),
        pytest.param(
            12,
            "; these were left out, after the agents, what belongs to them, the functions "
            "their gateway targets name, the roles of these, and what a collected policy of a "
            "role kept names by its ARN, id or name, with the role of each, in a stable order",
            id="both-tiers-whole",
        ),
    ],
)
def test_the_gap_of_the_budget_says_what_was_kept_first(
    monkeypatch: pytest.MonkeyPatch, budget: int, said: str
) -> None:
    """The first tier of the reviewer's case holds five resources (two runtimes, their
    endpoints and their role) and the second three: the sentence says which were kept
    whole, also when the agents alone are more than the budget (review V4b, J-3)."""
    monkeypatch.setattr(converter, "NODE_BUDGET", budget)
    converted = convert(load_snapshot(json.dumps(_reached_through("interpreter")).encode()))
    gaps = [
        gap.sentence for gap in converted.gaps if "more resources than one scan" in gap.sentence
    ]
    assert gaps
    assert all(f"one scan takes ({budget}){said}" in gap for gap in gaps)
    kept = [change["address"] for change in converted.plan["resource_changes"]]  # type: ignore[union-attr]
    assert len(kept) <= budget


# -- J-6: a customer managed policy the agent's role attaches ----------------------------------


def test_the_customer_managed_policy_of_an_agent_s_role_is_kept_before_a_flood(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review V4b (m04): taking attached customer managed policies out of the first tier
    lost the HIGH definite secrets-read path of the ledger agent under a flood of tables,
    which sort before ``aws_iam_policy``; no fixture held such a policy."""
    case = "customer_managed_policy"
    whole = convert(load_snapshot(cases.path_of(case).read_bytes()))
    data: Json = json.loads(cases.path_of(case).read_text(encoding="utf-8"))
    names = [f"flood_{index:03d}" for index in range(60)]
    _page(data, "ListTables")["TableNames"] += names
    spec = spec_for("dynamodb", "GetResourcePolicy")
    table = f"arn:aws:dynamodb:{cases.REGION}:{cases.ACCOUNT}:table/"
    data["calls"] += [
        {
            "service": "dynamodb",
            "operation": "GetResourcePolicy",
            "parameters": {"ResourceArn": f"{table}{name}"},
            "result": {"outcome": "absent", "code": sorted(spec.absent_codes)[0]},
        }
        for name in names
    ]
    secret = "aws_secretsmanager_secret.finance_ledger_credentials"
    before = _scan(json.loads(cases.path_of(case).read_text(encoding="utf-8")))
    assert ("high", "definite", secret) in before[1]
    monkeypatch.setattr(
        converter,
        "NODE_BUDGET",
        len(whole.plan["resource_changes"]),  # type: ignore[arg-type]
    )
    addresses, paths, gaps = _scan(data)
    assert gaps
    assert "aws_iam_policy.read_ledger_credentials" in addresses
    assert ("high", "definite", secret) in paths


def test_what_the_budget_keeps_is_the_head_of_its_order(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resources are kept in order until one does not fit, and none after it is kept, so
    that the sentence of the gap is true of what was kept. The agents' policy names a
    repository, which comes with its policy: at a budget of seven it does not fit after
    the five of the first tier and the interpreter, and the interpreter's role, one
    resource that would fit, is left out with it."""
    data = _reached_through("interpreter")
    repository = f"arn:aws:ecr:{cases.REGION}:{cases.ACCOUNT}:repository/agents/billing"
    _shared_statements(data).append(
        {"Sid": "Pull", "Effect": "Allow", "Action": "ecr:BatchGetImage", "Resource": repository}
    )
    policy = next(
        call
        for call in data["calls"]
        if call["operation"] == "GetRepositoryPolicy"
        and call["parameters"]["repositoryName"] == "agents/billing"
    )
    text = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Principal": "*", "Action": "ecr:DeleteRepository"}],
    }
    policy["result"] = {
        "outcome": "ok",
        "pages": [
            {"data": {"repositoryName": "agents/billing", "policyText": text}, "withheld": []}
        ],
    }
    monkeypatch.setattr(converter, "NODE_BUDGET", 7)
    converted = convert(load_snapshot(json.dumps(data).encode()))
    kept = {change["address"] for change in converted.plan["resource_changes"]}  # type: ignore[union-attr]
    assert "aws_bedrockagentcore_code_interpreter.reports_interpreter" in kept
    assert "aws_ecr_repository.agents_billing" not in kept
    assert "aws_iam_role.reports_interpreter" not in kept
    assert len(kept) == 6
    monkeypatch.setattr(converter, "NODE_BUDGET", 8)
    converted = convert(load_snapshot(json.dumps(data).encode()))
    kept = {change["address"] for change in converted.plan["resource_changes"]}  # type: ignore[union-attr]
    assert {"aws_ecr_repository.agents_billing", "aws_ecr_repository_policy.agents_billing"} <= kept


# -- The depth and the order of the second tier (review V5b, 5) --------------------------------

ROLE = f"arn:aws:iam::{cases.ACCOUNT}:role/"
WAREHOUSE_ARN = (
    f"arn:aws:secretsmanager:{cases.REGION}:{cases.ACCOUNT}:"
    "secret:analytics/warehouse-credentials-Ab12Cd"
)


def _statement(action: str, resource: str) -> Json:
    return {"Effect": "Allow", "Action": action, "Resource": resource}


def _document(*statements: Json) -> Json:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _chain(data: Json, hops: int, last: Json) -> None:
    """The agents' shared role assumes chain-r1 instead of naming the interpreter, chain-r1
    assumes chain-r2 and so on to chain-r<hops>, whose policy holds ``last``: what the
    last role's policy names joins the second tier at step ``hops + 1``."""
    sandbox = next(
        s for s in _shared_statements(data) if s["Sid"] == "BedrockAgentCoreCodeInterpreter"
    )
    sandbox["Action"], sandbox["Resource"] = "sts:AssumeRole", f"{ROLE}chain-r1"
    iam = _page(data, "GetAccountAuthorizationDetails")
    shared = next(role for role in iam["RoleDetailList"] if role["RoleName"] == SHARED_ROLE)
    before = shared["Arn"]
    for hop in range(1, hops + 1):
        then = _statement("sts:AssumeRole", f"{ROLE}chain-r{hop + 1}") if hop < hops else last
        trust = {"Effect": "Allow", "Principal": {"AWS": before}, "Action": "sts:AssumeRole"}
        iam["RoleDetailList"].append(
            {
                "RoleName": f"chain-r{hop}",
                "Arn": f"{ROLE}chain-r{hop}",
                "AssumeRolePolicyDocument": _document(trust),
                "RolePolicyList": [{"PolicyName": "next", "PolicyDocument": _document(then)}],
                "AttachedManagedPolicies": [],
            }
        )
        before = f"{ROLE}chain-r{hop}"


def _kept(data: Json) -> tuple[set[str], list[str]]:
    converted = convert(load_snapshot(json.dumps(data).encode()))
    changes: list[Json] = converted.plan["resource_changes"]  # type: ignore[assignment]
    gaps = [g.sentence for g in converted.gaps if "more resources than one scan" in g.sentence]
    return {change["address"] for change in changes}, gaps


def _fits_all_but_the_flood(monkeypatch: pytest.MonkeyPatch, data: Json) -> None:
    """A budget that holds every resource of ``data`` but the 60 providers of the flood,
    which sort before every kind the chain reaches in the stable order of the rest."""
    whole, _ = _kept(data)
    monkeypatch.setattr(converter, "NODE_BUDGET", len(whole) - 60)


def test_what_the_last_role_of_the_deepest_chain_names_joins_the_second_tier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review V5b (M08): four roles, each gained by assuming the one before it as far as
    the analysis follows such hops (``access.MAX_ASSUME_DEPTH``), and the last reads the
    warehouse secret, which joins at the step after the last role. A second tier one step
    shorter left the secret to the rest, behind a flood of providers, and turned the
    agents' HIGH definite path to it into a MEDIUM conditional one to a secret outside the
    input, with a gap that said the second tier had been kept whole."""
    assert converter.MAX_ASSUME_DEPTH == 4
    data = _reached_through("interpreter")
    _chain(data, 4, _statement("secretsmanager:GetSecretValue", WAREHOUSE_ARN))
    _fits_all_but_the_flood(monkeypatch, data)
    kept, gaps = _kept(data)
    assert {f"aws_iam_role.chain_r{hop}" for hop in range(1, 5)} | {WAREHOUSE} <= kept
    assert gaps and all(converter._KEPT[2] in gap for gap in gaps)
    _, paths, _ = _scan(data)
    assert paths == TWO_HIGH_DEFINITE


def test_a_role_a_resource_runs_as_joins_at_the_deepest_step(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review V5b (M09): three roles of a chain, and the third names the code interpreter,
    which joins at the fourth step, as deep as the analysis gains roles: the role the
    interpreter runs as joins with it, and the secret that role reads one step later. A
    second tier that gains roles one step less left both to the rest, behind the flood."""
    data = _reached_through("interpreter")
    _chain(data, 3, _statement("bedrock-agentcore:InvokeCodeInterpreter", INTERPRETER))
    _fits_all_but_the_flood(monkeypatch, data)
    kept, gaps = _kept(data)
    assert {
        "aws_bedrockagentcore_code_interpreter.reports_interpreter",
        "aws_iam_role.reports_interpreter",
        WAREHOUSE,
    } <= kept
    assert gaps and all(converter._KEPT[2] in gap for gap in gaps)


def test_the_second_tier_keeps_an_earlier_step_before_a_later_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review V5b (M10): within the second tier a resource of an earlier step comes before
    one of a later step, whatever their kinds. The interpreter's role, of the first step,
    also names a table, of the second, whose kind sorts before a role's: at a budget that
    holds the first tier and the first step only, the role is kept and the table and the
    warehouse secret are left out, with the sentence of a cut inside the second tier."""
    data = _reached_through("interpreter", providers=0)
    table = f"arn:aws:dynamodb:{cases.REGION}:{cases.ACCOUNT}:table/aa_reports"
    iam = _page(data, "GetAccountAuthorizationDetails")
    role = next(r for r in iam["RoleDetailList"] if r["Arn"] == INTERPRETER_ROLE)
    role["RolePolicyList"].append(
        {"PolicyName": "table", "PolicyDocument": _document(_statement("dynamodb:*", table))}
    )
    _page(data, "ListTables")["TableNames"].append("aa_reports")
    spec = spec_for("dynamodb", "GetResourcePolicy")
    data["calls"].append(
        {
            "service": "dynamodb",
            "operation": "GetResourcePolicy",
            "parameters": {"ResourceArn": table},
            "result": {"outcome": "absent", "code": sorted(spec.absent_codes)[0]},
        }
    )
    # The first tier (two runtimes, their endpoints and their role) and the first step
    # (the interpreter and its role)
    monkeypatch.setattr(converter, "NODE_BUDGET", 7)
    kept, gaps = _kept(data)
    assert {
        "aws_bedrockagentcore_code_interpreter.reports_interpreter",
        "aws_iam_role.reports_interpreter",
    } <= kept
    assert "aws_dynamodb_table.aa_reports" not in kept and WAREHOUSE not in kept
    assert len(kept) == 7
    assert gaps and all(converter._KEPT[1] in gap for gap in gaps)

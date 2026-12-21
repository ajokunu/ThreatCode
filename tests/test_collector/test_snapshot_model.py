"""The snapshot model and its loader: strict, bounded, and checked against the allowlist."""

from __future__ import annotations

import json
from typing import Any

import pytest

from threatcode.agentcore.collector import snapshot as snapshot_module
from threatcode.agentcore.collector.allowlist import spec_for
from threatcode.agentcore.collector.redact import RedactionError
from threatcode.agentcore.collector.snapshot import (
    Absent,
    Call,
    Denied,
    Failed,
    NotMade,
    Ok,
    Page,
    Snapshot,
    SnapshotError,
    Source,
    Throttled,
    Truncated,
    dump_snapshot,
    load_snapshot,
    page_from_answer,
    replace_account_ids,
)

AC = "bedrock-agentcore-control"
ACCOUNT = "123456789012"
OTHER = "210987654321"
CANARY = "CANARY-51c2"
RUNTIME_ID = "agent_one-AbCdEf1234"
RUNTIME_ARN = f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:runtime/{RUNTIME_ID}"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/agent-role"
IMAGE = f"{ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com/a:v1"
CEDAR = f'permit(principal == AgentCore::OAuthUser::"{OTHER}", action, resource);'


def source(**changes: Any) -> Source:
    fields: dict[str, Any] = {
        "region": "us-east-1",
        "partition": "aws",
        "account": ACCOUNT,
        "account_ids": "kept",
        "threatcode_version": "0.9.1",
        "botocore_version": "1.44.11",
        "collected_utc": "2026-11-24T10:00:00Z",
    }
    fields.update(changes)
    return Source(**fields)


def page(service: str, operation: str, answer: dict[str, Any]) -> Page:
    return page_from_answer(spec_for(service, operation), answer)


def sample() -> Snapshot:
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {
                        "aws:SourceAccount": ACCOUNT,
                        "aws:ResourceAccount": int(ACCOUNT),
                    },
                    "ForAnyValue:StringLike": {
                        "aws:PrincipalOrgPaths": "o-abcdefghij/r-ab12/ou-ab12-cdefghij/*"
                    },
                },
            },
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{OTHER}:root"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abcdefghij"}},
            },
        ],
    }
    calls = (
        Call(
            service="sts",
            operation="GetCallerIdentity",
            result=Ok(outcome="ok", pages=(Page(data={}),)),
        ),
        Call(
            service="iam",
            operation="GetAccountAuthorizationDetails",
            parameters={"Filter": ("Role", "LocalManagedPolicy")},
            result=Ok(
                outcome="ok",
                pages=(
                    page(
                        "iam",
                        "GetAccountAuthorizationDetails",
                        {
                            "RoleDetailList": [
                                {
                                    "RoleName": "agent-role",
                                    "Arn": ROLE_ARN,
                                    "AssumeRolePolicyDocument": trust,
                                }
                            ]
                        },
                    ),
                ),
            ),
        ),
        Call(
            service=AC,
            operation="GetAgentRuntime",
            parameters={"agentRuntimeId": RUNTIME_ID, "agentRuntimeVersion": "1"},
            result=Ok(
                outcome="ok",
                pages=(
                    page(
                        AC,
                        "GetAgentRuntime",
                        {
                            "agentRuntimeArn": RUNTIME_ARN,
                            "agentRuntimeId": RUNTIME_ID,
                            "agentRuntimeName": "agent",
                            "roleArn": ROLE_ARN,
                            "agentRuntimeArtifact": {
                                "containerConfiguration": {"containerUri": IMAGE}
                            },
                            "status": "bad value",
                        },
                    ),
                ),
            ),
        ),
        Call(
            service=AC,
            operation="ListPolicies",
            parameters={"policyEngineId": "pe-1"},
            result=Truncated(
                outcome="truncated",
                cap="pages",
                pages=(
                    page(
                        AC,
                        "ListPolicies",
                        {
                            "policies": [
                                {
                                    "policyId": "p1",
                                    "policyEngineId": "pe-1",
                                    "policyArn": f"{RUNTIME_ARN.split(':runtime/')[0]}:"
                                    "policy-engine/pe-1/policy/p1",
                                    "definition": {"cedar": {"statement": CEDAR}},
                                }
                            ]
                        },
                    ),
                ),
            ),
        ),
        Call(
            service="lambda",
            operation="GetFunctionConfiguration",
            parameters={"FunctionName": f"arn:aws:lambda:us-east-1:{OTHER}:function:tool"},
            result=NotMade(outcome="not_made", reason="another_account"),
        ),
        Call(
            service="s3",
            operation="GetBucketPolicy",
            parameters={"Bucket": f"logs-{ACCOUNT}"},
            result=Absent(outcome="absent", code="NoSuchBucketPolicy"),
        ),
        Call(
            service=AC,
            operation="ListGateways",
            result=Throttled(outcome="throttled", code="ThrottlingException"),
        ),
        Call(
            service=AC,
            operation="ListMemories",
            result=Failed(outcome="failed", code="EndpointConnectionError"),
        ),
    )
    return Snapshot(format="threatcode.agentcore.snapshot", version=1, source=source(), calls=calls)


def as_json(snapshot: Snapshot) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(dump_snapshot(snapshot))
    return loaded


def raw(document: dict[str, Any]) -> bytes:
    return json.dumps(document).encode()


class TestModel:
    def test_a_snapshot_round_trips(self) -> None:
        snapshot = sample()
        assert load_snapshot(dump_snapshot(snapshot)) == snapshot
        assert dump_snapshot(snapshot).isascii()

    def test_withheld_values_are_recorded(self) -> None:
        (runtime,) = [c for c in sample().calls if c.operation == "GetAgentRuntime"]
        assert isinstance(runtime.result, Ok)
        assert runtime.result.pages[0].withheld == ("status",)

    def test_a_withheld_list_item_round_trips(self) -> None:
        call = Call(
            service="dynamodb",
            operation="ListTables",
            result=Ok(
                outcome="ok",
                pages=(page("dynamodb", "ListTables", {"TableNames": ["a", CANARY + " b", "c"]}),),
            ),
        )
        snapshot = sample()
        with_list = Snapshot(
            format=snapshot.format,
            version=snapshot.version,
            source=snapshot.source,
            calls=(*snapshot.calls, call),
        )
        data = dump_snapshot(with_list)
        assert CANARY.encode() not in data
        loaded = load_snapshot(data)
        assert loaded == with_list
        result = loaded.calls[-1].result
        assert isinstance(result, Ok)
        assert result.pages[0].data == {"TableNames": ["a", None, "c"]}
        assert result.pages[0].withheld == ("TableNames[1]",)

    def test_complete_only_when_nothing_is_left_unknown(self) -> None:
        assert not sample().complete
        snapshot = sample()
        done = Snapshot(
            format=snapshot.format,
            version=snapshot.version,
            source=snapshot.source,
            calls=tuple(c for c in snapshot.calls if isinstance(c.result, (Ok, Absent))),
        )
        assert done.complete

    def test_models_are_frozen(self) -> None:
        snapshot = sample()
        with pytest.raises(Exception):
            snapshot.calls = ()  # type: ignore[misc]

    @pytest.mark.parametrize(
        "change",
        [
            lambda d: d.update(extra=1),
            lambda d: d["source"].update(account=1234),
            lambda d: d["source"].update(account="1234"),
            lambda d: d["source"].update(region="us east 1"),
            lambda d: d["source"].update(account_ids="maybe"),
            lambda d: d["source"].update(caller="arn:aws:iam::123456789012:user/me"),
            lambda d: d.update(version="1"),
            lambda d: d["calls"][0].update(service="sts", operation="AssumeRole"),
            lambda d: d["calls"][0]["result"].update(outcome="fine"),
            lambda d: d["calls"][4]["result"].update(code=f"denied: {CANARY} message"),
            lambda d: d["calls"][4]["result"].update(message=CANARY),
            lambda d: d["calls"][1]["parameters"].update(
                Filter=["Role", "LocalManagedPolicy", "User"]
            ),
            lambda d: d["calls"][1]["parameters"].update(Marker="next"),
            lambda d: d["calls"][2]["parameters"].update(agentRuntimeId=CANARY + " x"),
            lambda d: d["calls"][2]["result"]["pages"][0]["data"].update(description=CANARY),
            lambda d: d["calls"][2]["result"]["pages"][0]["data"].update(roleArn=CANARY),
            lambda d: d["calls"][2]["result"]["pages"].append({"data": {}}),
            lambda d: d["calls"][2]["result"].update(outcome="truncated", cap="pages"),
            lambda d: d["calls"][2]["result"]["pages"][0].update(withheld=[CANARY]),
            lambda d: d["calls"][5]["result"].update(code="AccessDenied"),
            lambda d: d["calls"][0]["result"].update(pages=[]),
        ],
    )
    def test_anything_off_the_model_is_refused_without_its_value(self, change: Any) -> None:
        document = as_json(sample())
        change(document)
        with pytest.raises(SnapshotError) as caught:
            load_snapshot(raw(document))
        assert CANARY not in str(caught.value)

    def test_the_constructor_checks_the_allowlist_too(self) -> None:
        with pytest.raises(ValueError):
            Call(
                service=AC,
                operation="GetAgentRuntime",
                parameters={"agentRuntimeId": RUNTIME_ID, "agentRuntimeVersion": "1"},
                result=Ok(outcome="ok", pages=(Page(data={"description": CANARY}),)),
            )
        with pytest.raises(ValueError):
            Call(
                service="secretsmanager",
                operation="GetSecretValue",
                result=Denied(outcome="denied", code="X"),
            )


class TestLoader:
    def test_too_big(self, monkeypatch: pytest.MonkeyPatch) -> None:
        data = dump_snapshot(sample())
        monkeypatch.setattr(snapshot_module, "MAX_SNAPSHOT_BYTES", len(data) - 1)
        with pytest.raises(SnapshotError, match="more than the limit of a snapshot"):
            load_snapshot(data)

    def test_too_deep(self) -> None:
        for opener, closer in (("[", "]"), ('{"a":', "}")):
            deep = (opener * 100_000 + "1" + closer * 100_000).encode()
            with pytest.raises(SnapshotError, match="nested deeper"):
                load_snapshot(deep)

    def test_brackets_in_strings_do_not_count_as_nesting(self) -> None:
        document = as_json(sample())
        document["calls"][3]["result"]["pages"][0]["data"]["policies"][0]["definition"]["cedar"][
            "statement"
        ] = "[" * 200 + '\\"' + "{" * 200
        assert as_json(load_snapshot(raw(document))) == document

    def test_a_deep_policy_document_is_refused(self) -> None:
        document = as_json(sample())
        nested: Any = "x"
        for _ in range(40):
            nested = {"n": nested}
        role = document["calls"][1]["result"]["pages"][0]["data"]["RoleDetailList"][0]
        role["AssumeRolePolicyDocument"] = {"Statement": nested}
        with pytest.raises(SnapshotError):
            load_snapshot(raw(document))

    @pytest.mark.parametrize(
        "data",
        [
            b"\xff\xfe not utf-8",
            b"{not json",
            b"[1, 2]",
            b'"text"',
            b'{"format": "threatcode.agentcore.snapshot", "version": 2}',
            b'{"format": "other", "version": 1}',
            b'{"format": "threatcode.agentcore.snapshot", "format": "x", "version": 1}',
            b"1" * 5000,
        ],
    )
    def test_not_a_snapshot(self, data: bytes) -> None:
        with pytest.raises(SnapshotError):
            load_snapshot(data)

    def test_a_duplicate_key_anywhere_is_refused(self) -> None:
        text = dump_snapshot(sample()).decode()
        text = text.replace('"roleArn": ', f'"roleArn": "{CANARY}", "roleArn": ', 1)
        with pytest.raises(SnapshotError, match="duplicate key") as caught:
            load_snapshot(text.encode())
        assert CANARY not in str(caught.value)

    def test_only_bytes_are_read(self) -> None:
        with pytest.raises(SnapshotError):
            load_snapshot("/etc/passwd")  # type: ignore[arg-type]


class TestAccountIds:
    def test_equal_ids_stay_equal_and_different_ids_stay_different(self) -> None:
        before = dump_snapshot(sample()).decode()
        replaced = replace_account_ids(sample())
        after = dump_snapshot(replaced).decode()
        assert ACCOUNT not in after and OTHER not in after
        assert "o-abcdefghij" not in after and "ou-ab12-cdefghij" not in after
        assert replaced.source.account == "000000000000"
        assert replaced.source.account_ids == "replaced"
        # The same id everywhere it appears: ARNs, a bare condition value, a bucket
        # name, a registry host; the other account in a trust policy, a Lambda
        # parameter and Cedar text
        assert before.count(ACCOUNT) == after.count("000000000000")
        assert before.count(OTHER) == after.count("000000000001")
        assert after.count("o-0000000000") == 2
        assert "ou-0000-00000000" in after
        assert '"logs-000000000000"' in after
        assert "000000000000.dkr.ecr" in after
        assert 'OAuthUser::\\"000000000001\\"' in after
        assert "arn:aws:lambda:us-east-1:000000000001:function:tool" in after
        # Nothing else changed
        assert (
            after.replace("000000000000", ACCOUNT)
            .replace("000000000001", OTHER)
            .replace("o-0000000000", "o-abcdefghij")
            .replace("ou-0000-00000000", "ou-ab12-cdefghij")
            .replace('"replaced"', '"kept"')
            .replace(f'"aws:ResourceAccount": "{ACCOUNT}"', f'"aws:ResourceAccount": {ACCOUNT}')
            == before
        )

    def test_an_account_id_written_as_a_number_is_replaced_as_text(self) -> None:
        replaced = replace_account_ids(sample())
        (call,) = [c for c in replaced.calls if c.operation == "GetAccountAuthorizationDetails"]
        assert isinstance(call.result, Ok)
        trust: Any = call.result.pages[0].data["RoleDetailList"]
        condition = trust[0]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]
        assert condition["StringEquals"] == {
            "aws:SourceAccount": "000000000000",
            "aws:ResourceAccount": "000000000000",
        }

    def test_the_result_still_validates(self) -> None:
        replaced = replace_account_ids(sample())
        assert load_snapshot(dump_snapshot(replaced)) == replaced

    def test_ids_are_not_replaced_twice(self) -> None:
        with pytest.raises(RedactionError, match="already replaced"):
            replace_account_ids(replace_account_ids(sample()))

    def test_an_id_equal_to_a_replacement_is_refused(self) -> None:
        snapshot = sample()
        clash = Snapshot(
            format=snapshot.format,
            version=snapshot.version,
            source=snapshot.source,
            calls=(
                *snapshot.calls,
                Call(
                    service="s3",
                    operation="GetBucketPolicy",
                    parameters={"Bucket": "b-000000000001"},
                    result=Absent(outcome="absent", code="NoSuchBucket"),
                ),
            ),
        )
        with pytest.raises(RedactionError, match="keep-account-ids"):
            replace_account_ids(clash)


# -- A call the collector decided not to make (plan amendment J-5) -------------------------------


_VERSION_UNKNOWN = {"outcome": "not_made", "reason": "version_unknown"}


def _not_made(reason: str, **parameters: Any) -> dict[str, Any]:
    return {
        "service": "s3",
        "operation": "GetBucketPolicy",
        "parameters": parameters,
        "result": {"outcome": "not_made", "reason": reason},
    }


@pytest.mark.parametrize(
    ("reason", "parameters"),
    [
        ("region_unknown", {"Bucket": "reports-bucket"}),
        ("region_of_another_partition", {"Bucket": "reports-bucket"}),
        ("parameter_refused", {}),
    ],
)
def test_a_call_not_made_is_kept_with_its_reason_and_leaves_the_snapshot_incomplete(
    reason: str, parameters: dict[str, Any]
) -> None:
    call = Call.model_validate_json(json.dumps(_not_made(reason, **parameters)))
    assert call.result.outcome == "not_made"
    snapshot = Snapshot(
        format="threatcode.agentcore.snapshot", version=1, source=source(), calls=(call,)
    )
    assert snapshot.complete is False
    assert load_snapshot(dump_snapshot(snapshot)) == snapshot


@pytest.mark.parametrize(
    ("reason", "parameters"),
    [
        ("region_unknown", {}),
        ("region_unknown", {"Bucket": "Legacy_Bucket"}),
        ("region_unknown", {"Bucket": "reports-bucket", "Extra": "x"}),
        ("parameter_refused", {"Bucket": "Legacy_Bucket"}),
        ("parameter_refused", {"Bucket": "reports-bucket"}),
        ("some_other_reason", {"Bucket": "reports-bucket"}),
    ],
)
def test_a_call_not_made_is_checked_as_strictly_as_any_call(
    reason: str, parameters: dict[str, Any]
) -> None:
    with pytest.raises(ValueError):
        Call.model_validate_json(json.dumps(_not_made(reason, **parameters)))


def _runtime_not_made(operation: str = "GetAgentRuntime", **parameters: Any) -> dict[str, Any]:
    return {
        "service": "bedrock-agentcore-control",
        "operation": operation,
        "parameters": parameters,
        "result": {"outcome": "not_made", "reason": "version_unknown"},
    }


RUNTIME_ID = "ops_agent-Lp3Kj8Hg2F"


def test_a_runtime_read_not_made_for_its_version_holds_the_id_alone() -> None:
    """Y-2: no endpoint names a version, so the call holds the runtime's id and no version,
    and leaves the snapshot incomplete."""
    call = Call.model_validate_json(json.dumps(_runtime_not_made(agentRuntimeId=RUNTIME_ID)))
    snapshot = Snapshot(
        format="threatcode.agentcore.snapshot", version=1, source=source(), calls=(call,)
    )
    assert snapshot.complete is False
    assert load_snapshot(dump_snapshot(snapshot)) == snapshot


@pytest.mark.parametrize(
    "call",
    [
        _runtime_not_made(agentRuntimeId=RUNTIME_ID, agentRuntimeVersion="1"),
        _runtime_not_made(),
        _runtime_not_made(agentRuntimeId=RUNTIME_ID, qualifier="DEFAULT"),
        _runtime_not_made(agentRuntimeId="not/an id"),
        _runtime_not_made("ListAgentRuntimeEndpoints", agentRuntimeId=RUNTIME_ID),
        {**_not_made("region_unknown", Bucket="reports-bucket"), "result": _VERSION_UNKNOWN},
    ],
    ids=["a version", "no id", "another parameter", "a bad id", "another operation", "s3"],
)
def test_a_call_not_made_for_an_unknown_version_is_refused_in_any_other_form(
    call: dict[str, Any],
) -> None:
    with pytest.raises(ValueError):
        Call.model_validate_json(json.dumps(call))
    with pytest.raises(SnapshotError):
        load_snapshot(_snapshot_of(call))


# -- One account and one Region per run (review U-1) ------------------------------------------


def _function(arn: str, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "service": "lambda",
        "operation": "GetFunctionConfiguration",
        "parameters": {"FunctionName": arn},
        "result": result,
    }


def _snapshot_of(*calls: dict[str, Any]) -> bytes:
    return raw(
        {
            "format": "threatcode.agentcore.snapshot",
            "version": 1,
            "source": source().model_dump(mode="json"),
            "calls": list(calls),
        }
    )


OWN_FUNCTION = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:tool"
FOREIGN = {
    "another_account": f"arn:aws:lambda:us-east-1:{OTHER}:function:tool",
    "another_region": f"arn:aws:lambda:eu-west-1:{ACCOUNT}:function:tool",
    "another_partition": f"arn:aws-cn:lambda:cn-north-1:{ACCOUNT}:function:tool",
}


@pytest.mark.parametrize("reason", sorted(FOREIGN))
def test_an_answer_for_an_arn_outside_the_source_s_scope_is_refused(reason: str) -> None:
    denied = {"outcome": "denied", "code": "AccessDeniedException"}
    with pytest.raises(SnapshotError, match="not of the account, Region and partition"):
        load_snapshot(_snapshot_of(_function(FOREIGN[reason], denied)))
    not_made = {"outcome": "not_made", "reason": reason}
    loaded = load_snapshot(_snapshot_of(_function(FOREIGN[reason], not_made)))
    assert not loaded.complete


@pytest.mark.parametrize(
    ("arn", "reason"),
    [
        (OWN_FUNCTION, "another_account"),
        (FOREIGN["another_region"], "another_account"),
        (FOREIGN["another_account"], "another_region"),
    ],
)
def test_a_call_not_made_for_its_scope_must_name_an_arn_of_that_scope(
    arn: str, reason: str
) -> None:
    with pytest.raises(SnapshotError, match="carries no ARN of that scope"):
        load_snapshot(_snapshot_of(_function(arn, {"outcome": "not_made", "reason": reason})))


def test_with_account_ids_replaced_the_scope_still_holds() -> None:
    snapshot = sample()
    replaced = replace_account_ids(snapshot)
    (function,) = [call for call in replaced.calls if call.operation == "GetFunctionConfiguration"]
    assert function.parameters["FunctionName"] == (
        "arn:aws:lambda:us-east-1:000000000001:function:tool"
    )
    assert replaced.source.account == "000000000000"
    assert load_snapshot(dump_snapshot(replaced)) == replaced

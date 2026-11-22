"""The scrubber removes account ids, key ids, tokens and caller ARNs, and fails closed.

The samples are transcripts and API answers of the shapes the lab produces,
with made-up identifying values planted in them. After scrubbing, none of the
planted values may be left, what a reader needs must still be there, and a
text that still holds something identifying must not be written at all.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from labkit import guard, scrub

from tests.test_lab import fake_tools

ACCOUNT = fake_tools.ACCOUNT
OTHER_ACCOUNT = "8" * 12
CALLER = guard.Caller(
    account=ACCOUNT,
    arn=fake_tools.CALLER_ARN,
    user_id=f"{fake_tools.CALLER_USER_ID}:{fake_tools.CALLER_SESSION}",
)
KEY_ID = "AKIA" + "IOSFODNN7" + "EXAMPLE"
TEMPORARY_KEY_ID = "ASIA" + "Q" * 16
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
SESSION_TOKEN = "IQoJb3JpZ2luX2VjE" + "Ab1" * 60 + "=="
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLWJ5dGVz"
REQUEST_ID = "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"
PLANTED = (
    ACCOUNT,
    OTHER_ACCOUNT,
    fake_tools.CALLER_ROLE,
    fake_tools.CALLER_SESSION,
    fake_tools.CALLER_USER_ID,
    KEY_ID,
    TEMPORARY_KEY_ID,
    SECRET_KEY,
    SESSION_TOKEN,
    JWT,
    REQUEST_ID,
    "f00dfeedf00dfeed9876",
    "hunter2-the-secret-value",
    "jane.doe@example.org",
    "/Users/jane",
)

LAB_ROLE = "tc_aclab_r1a_shared_role"
DIGEST = "sha256:" + "0123456789abcdef" * 4

SAMPLE_TRANSCRIPT: dict[str, Any] = {
    "proof": "memory-read",
    "stack": "vulnerable",
    "runs": [
        {
            "entry": "agent_a",
            "steps": [
                {
                    "step": "read",
                    "prompt": "bedrock-agentcore:ListEvents "
                    "memory_id=tc_aclab_r1a_memory_b-MemB000000",
                    "answer": {
                        "agent": "agent_a",
                        "ok": True,
                        "result": {
                            "identity": f"arn:aws:sts::{ACCOUNT}:assumed-role/{LAB_ROLE}/"
                            "BedrockAgentCore-7f3a",
                            "markers": ["tc-lab-marker written-by=agent_b run=r1a"],
                            "image_digest": DIGEST,
                        },
                    },
                },
                {
                    "step": "denied",
                    "answer": {
                        "error_message": f"User: arn:aws:sts::{ACCOUNT}:assumed-role/{LAB_ROLE}/"
                        f"session-1 is not authorized to perform: ecr:BatchGetImage on resource: "
                        f"arn:aws:ecr:us-west-2:{ACCOUNT}:repository/tc_aclab_r1a_agent_b",
                        "ResponseMetadata": {"RequestId": REQUEST_ID, "HTTPStatusCode": 403},
                    },
                },
            ],
        }
    ],
    "operator": {
        "Arn": fake_tools.CALLER_ARN,
        "UserId": CALLER.user_id,
        "note": f"run by {fake_tools.CALLER_ROLE} as {fake_tools.CALLER_SESSION}",
    },
    "leaks": {
        "Credentials": {
            "AccessKeyId": TEMPORARY_KEY_ID,
            "SecretAccessKey": SECRET_KEY,
            "SessionToken": SESSION_TOKEN,
        },
        "authorizationToken": "QVdTOnNvbWV0aGluZw==",
        "SecretString": "hunter2-the-secret-value",
        "downloadUrl": f"https://bucket.s3.amazonaws.com/layer?X-Amz-Credential={TEMPORARY_KEY_ID}"
        "&X-Amz-Signature=f00dfeedf00dfeed9876",
        "nextToken": "opaque-paging-token",
        "free_text": f"key {KEY_ID} secret {SECRET_KEY} token {SESSION_TOKEN} jwt {JWT} "
        f"other account {OTHER_ACCOUNT} mail jane.doe@example.org home /Users/jane/work "
        f"url https://x.example/y?X-Amz-Signature=f00dfeedf00dfeed9876&ok=1 "
        f"request {REQUEST_ID} aws_secret_access_key = {SECRET_KEY}",
        "x-amzn-RequestId": REQUEST_ID,
        "other_principal": f"arn:aws:iam::{ACCOUNT}:role/OrganizationAccountAccessRole",
        "grouped": f"{ACCOUNT[:4]}-{ACCOUNT[4:8]}-{ACCOUNT[8:]}",
        "private_key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
    },
}


def _scrubber(mode: str = scrub.TRANSCRIPT) -> scrub.Scrubber:
    return scrub.Scrubber(account=ACCOUNT, caller_texts=CALLER.identifying_texts(), mode=mode)


def test_nothing_planted_survives_in_a_transcript() -> None:
    text = _scrubber().render(SAMPLE_TRANSCRIPT)
    for planted in PLANTED:
        assert planted not in text, planted
    assert fake_tools.CALLER_ARN not in text
    assert "opaque-paging-token" not in text
    assert "QVdTOnNvbWV0aGluZw" not in text
    assert "MIIEow" not in text
    assert "OrganizationAccountAccessRole" not in text


def test_what_a_reader_needs_stays_in_a_transcript() -> None:
    scrubbed = json.loads(_scrubber().render(SAMPLE_TRANSCRIPT))
    result = scrubbed["runs"][0]["steps"][0]["answer"]["result"]
    assert result["identity"] == f"arn:aws:sts::<account>:assumed-role/{LAB_ROLE}/<session>"
    assert result["markers"] == ["tc-lab-marker written-by=agent_b run=r1a"]
    assert result["image_digest"] == DIGEST
    denied = scrubbed["runs"][0]["steps"][1]["answer"]["error_message"]
    assert (
        f"assumed-role/{LAB_ROLE}/<session> is not authorized to perform: ecr:BatchGetImage"
        in denied
    )
    assert "arn:aws:ecr:us-west-2:<account>:repository/tc_aclab_r1a_agent_b" in denied
    prompt = scrubbed["runs"][0]["steps"][0]["prompt"]
    assert prompt == "bedrock-agentcore:ListEvents memory_id=tc_aclab_r1a_memory_b-MemB000000"
    assert scrubbed["proof"] == "memory-read"


def test_a_recording_keeps_its_arns_well_formed() -> None:
    answer = {
        "Role": {
            "Arn": f"arn:aws:iam::{ACCOUNT}:role/{LAB_ROLE}",
            "RoleId": "AROA" + "X" * 17,
            "AssumeRolePolicyDocument": {
                "Statement": [{"Condition": {"StringEquals": {"aws:SourceAccount": ACCOUNT}}}]
            },
        },
        "registry": f"{ACCOUNT}.dkr.ecr.us-west-2.amazonaws.com/tc_aclab_r1a_agent_a",
        "elsewhere": f"arn:aws:s3:::bucket-of-{OTHER_ACCOUNT}",
        "policy_as_text": json.dumps({"Resource": f"arn:aws:ecr:us-west-2:{ACCOUNT}:repository/*"}),
        "version": REQUEST_ID,
        "same_version": REQUEST_ID.upper(),
        "docs": "111122223333 and 444455556666 stay",
    }
    scrubbed = json.loads(_scrubber(scrub.FIXTURE).render(answer))
    assert scrubbed["Role"]["Arn"] == f"arn:aws:iam::123456789012:role/{LAB_ROLE}"
    condition = scrubbed["Role"]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]
    assert condition == {"StringEquals": {"aws:SourceAccount": "123456789012"}}
    assert scrubbed["registry"].startswith("123456789012.dkr.ecr.")
    assert json.loads(scrubbed["policy_as_text"]) == {
        "Resource": "arn:aws:ecr:us-west-2:123456789012:repository/*"
    }
    assert scrubbed["Role"]["RoleId"] == "<key-id>"
    # A UUID keeps its shape, and the same one maps to the same stand-in
    assert scrubbed["version"] == scrubbed["same_version"] == "00000000-0000-4000-8000-aaaa00000001"
    assert scrubbed["docs"] == "111122223333 and 444455556666 stay"
    text = json.dumps(scrubbed)
    assert ACCOUNT not in text and OTHER_ACCOUNT not in text


def test_the_documentation_account_as_the_account_of_the_run_is_still_replaced() -> None:
    scrubber = scrub.Scrubber(account="444455556666", mode=scrub.TRANSCRIPT)
    assert scrubber.text("arn:aws:iam::444455556666:role/tc_aclab_r1a_x") == (
        "arn:aws:iam::<account>:role/tc_aclab_r1a_x"
    )


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (f"the account is {ACCOUNT}", "account id of the run"),
        (f"another account {OTHER_ACCOUNT}", "twelve-digit"),
        (f"caller {fake_tools.CALLER_SESSION}", "names the caller"),
        (f"key {KEY_ID}", "access key id"),
        (f"jwt {JWT}", "JSON web token"),
        ("-----BEGIN PRIVATE KEY-----", "private key"),
        ("https://x/y?X-Amz-Signature=abcdef0123456789", "signed URL"),
        ("aws_secret_access_key = abc/def+ghi", "credential"),
        ("mail a.b@example.org", "e-mail"),
        (f"token {SESSION_TOKEN}", "long opaque value"),
    ],
)
def test_the_check_afterwards_finds_what_is_left(text: str, kind: str) -> None:
    problems = _scrubber().leaks(text)
    assert any(kind in problem for problem in problems), problems
    # A problem names the kind of thing, never the thing
    for problem in problems:
        for planted in PLANTED:
            assert planted not in problem


def test_a_clean_text_has_no_leak() -> None:
    clean = (
        f"arn:aws:sts::<account>:assumed-role/{LAB_ROLE}/<session> pulled {DIGEST} from "
        "123456789012.dkr.ecr.us-west-2.amazonaws.com at 2026-11-21T10:00:00Z in "
        "/aws/bedrock-agentcore/runtimes/tc_aclab_r1a_agent_a-RtA0000000-DEFAULT "
        "tc_aclab_r1abcdefgh_passrole_target_role"
    )
    assert _scrubber().leaks(clean) == []
    assert _scrubber().text(clean) == clean


def test_nothing_is_written_when_something_identifying_is_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If a rule fails to remove something, the file is not written at all."""
    scrubber = _scrubber()
    monkeypatch.setattr(scrub.Scrubber, "data", lambda self, value: value)
    target = tmp_path / "out" / "transcript.json"
    with pytest.raises(scrub.ScrubError) as caught:
        scrub.write_scrubbed(target, SAMPLE_TRANSCRIPT, scrubber)
    assert not target.exists()
    assert list(tmp_path.rglob("*")) in ([], [tmp_path / "out"])
    for planted in PLANTED:
        assert planted not in str(caught.value)


def test_a_written_file_is_private(tmp_path: Path) -> None:
    target = tmp_path / "run" / "transcripts" / "one.json"
    scrub.write_scrubbed(target, {"ok": True}, _scrubber())
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    assert target.stat().st_mode & 0o777 == 0o600
    assert not [path for path in target.parent.iterdir() if path.name.startswith(".")]


def test_everything_that_names_the_caller_is_known() -> None:
    texts = CALLER.identifying_texts()
    for expected in (
        ACCOUNT,
        fake_tools.CALLER_ARN,
        fake_tools.CALLER_ROLE,
        fake_tools.CALLER_SESSION,
    ):
        assert expected in texts
    assert list(texts) == sorted(texts, key=lambda text: (-len(text), text))
    user = guard.Caller(ACCOUNT, f"arn:aws:iam::{ACCOUNT}:user/path/jane.doe", "AIDA" + "U" * 17)
    assert "jane.doe" in user.identifying_texts()
    assert not user.is_root
    assert guard.Caller(ACCOUNT, f"arn:aws:iam::{ACCOUNT}:root", ACCOUNT).is_root
    assert CALLER.account_hint == "account ending in 9999"


def test_secret_keys_are_recognised_by_name() -> None:
    for key in (
        "SecretAccessKey",
        "session_token",
        "x-amz-security-token",
        "nextToken",
        "Password",
    ):
        assert scrub.is_secret_key(key), key
    for key in ("download_url_returned", "session_id", "secret_arn", "tokens_used", "prompt"):
        assert not scrub.is_secret_key(key), key
    assert scrub.is_request_id_key("x-amzn-RequestId")
    with pytest.raises(scrub.ScrubError):
        scrub.Scrubber(account="12345")
    with pytest.raises(scrub.ScrubError):
        scrub.Scrubber(mode="other")

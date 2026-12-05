"""The scrubber removes account ids, key ids, tokens and caller ARNs, and fails closed.

The samples are transcripts and API answers of the shapes the lab produces,
with made-up identifying values planted in them. After scrubbing, none of the
planted values may be left, what a reader needs must still be there, and a
text that still holds something identifying must not be written at all.
"""

from __future__ import annotations

import json
import sys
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
    """The scrubber as a script builds it: the account, the caller, and the run id it was given."""
    return scrub.Scrubber(
        account=ACCOUNT, caller_texts=CALLER.identifying_texts(), mode=mode, known=("r1a",)
    )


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
    if sys.platform != "win32":  # Windows keeps no mode bits, only a read-only flag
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


# ---------------------------------------------------------------------------
# The allowlist for free text: what is not known to be harmless is withheld
# ---------------------------------------------------------------------------

WITHHELD = scrub.WITHHELD

# Texts no list of patterns for identifiers foresees. None of them may survive.
UNFORESEEN = [
    ("an account id glued to letters", f"x{OTHER_ACCOUNT}y"),
    ("an account id glued to a name", f"backup{OTHER_ACCOUNT}"),
    ("a longer run of digits", "20261122" + OTHER_ACCOUNT),
    ("a hexadecimal token", "deadbeef" * 5),
    ("a lower-case token", "qwertzuiopasdfghjklyxcvbnm"),
    ("a short secret", "hunter2"),
    ("a short secret with a capital", "Tr0ub4dor"),
    ("a value after password=", "pw9x7"),
    ("a host name", "db01.internal.acme-corp.example"),
    ("a host name with an address in it", "ip-10-0-1-5.ec2.internal"),
    ("an IPv4 address", "10.12.0.7"),
    ("an IPv6 address", "fe80::1ff:fe23:4567:890a"),
    ("an organization id", "o-a1b2c3d4e5"),
    ("an organizational unit id", "ou-ab12-cdef3456"),
    ("a role named in camel case", "ProdDeployRole"),
    ("a user name", "jdoe42"),
    ("a base32 token", "JBSWY3DPEHPK3PXP"),
    ("a telephone number", "555-0142-7788"),
    ("a name in another script", "Jörg"),
]


@pytest.mark.parametrize(("what", "token"), UNFORESEEN, ids=[what for what, _ in UNFORESEEN])
def test_a_token_of_a_shape_that_is_not_known_is_withheld(what: str, token: str) -> None:
    for sentence in (
        f"the value is {token} here",
        f"password={token}",
        f"token: {token}",
        f'{{"note": "{token}"}}',
        f"({token})",
    ):
        scrubbed = _scrubber().text(sentence)
        assert token not in scrubbed, (what, scrubbed)
    in_data = _scrubber().render({"free_text": f"see {token}", "list": [token]})
    assert token not in in_data, what
    # What stands around it stays readable
    assert _scrubber().text(f"the value is {token} here").startswith("the value is ")


def test_the_first_pass_alone_lets_the_unforeseen_through() -> None:
    """Why there is a second pass: most of these have no pattern, and could not have one."""
    missed = [
        what for what, token in UNFORESEEN if token in _scrubber().identifiers(f"see {token} here")
    ]
    assert len(missed) >= 14, missed


def test_free_text_keeps_what_a_reader_needs() -> None:
    kept = (
        f"User: arn:aws:sts::<account>:assumed-role/{LAB_ROLE}/<session> is not authorized to "
        "perform: bedrock-agentcore:ListEvents on resource: "
        "arn:aws:bedrock-agentcore:us-west-2:<account>:memory/tc_aclab_r1a_memory_b-MemB000000 "
        "because no identity-based policy allows the bedrock-agentcore:ListEvents action"
    )
    assert _scrubber().text(kept) == kept
    for line in (
        "Plan: 20 to add, 0 to change, 0 to destroy.",
        "  # aws_iam_role.shared will be created",
        '      + "aws:SourceArn" = "arn:aws:bedrock-agentcore:us-west-2:123456789012:*"',
        "#5 [2/4] RUN pip install --no-cache-dir -r /app/requirements.txt",
        f"v1: digest: {DIGEST} size: 1234",
        "An error occurred (AccessDeniedException) when calling the CreateChangeSet operation",
        "Step 1 of 3: the stack without runtimes. This takes a few minutes.",
        "It costs about $0.0011 per hour while it exists, at 2026-11-22T08:15:00Z, in 12.5s.",
        "tc-lab-marker written-by=agent_b run=r1a",
        "~/threatcode-lab-runs/agentcore/r1a/transcripts/vulnerable-terraform/"
        "memory-read-20261122T081500Z.json",
    ):
        assert _scrubber().text(line) == line, line


def test_a_path_and_an_arn_keep_their_shape() -> None:
    scrubber = _scrubber()
    assert scrubber.text("arn:aws:s3:::zx81-backups/2026/dump.sql") == (
        f"arn:aws:s3:::{WITHHELD}/2026/{WITHHELD}"
    )
    assert scrubber.text("arn:aws:secretsmanager:us-west-2:123456789012:secret:crm7-Ab12Cd") == (
        f"arn:aws:secretsmanager:us-west-2:123456789012:secret:{WITHHELD}"
    )
    assert scrubber.text("/var/zx81/config/settings.json") == (
        f"/var/{WITHHELD}/config/settings.json"
    )
    assert scrubber.text("name: zx81.") == f"name: {WITHHELD}."


def test_a_word_in_mixed_case_must_be_one_the_kit_itself_writes() -> None:
    scrubber = _scrubber()
    # Names of AWS actions and error codes stand in the kit's own files
    for own in ("BatchGetImage", "AccessDeniedException", "AssumeRolePolicyDocument", "PutImage"):
        assert scrubber.text(own) == own
    # Words in one case are looked up without regard to case
    assert scrubber.text("Policy POLICY policy") == "Policy POLICY policy"
    # A name built from the same plain words, written the way roles are named, is not
    for foreign in ("PolicyAdminRole", "BillingReadOnly", "DataPipelineRuntime"):
        assert scrubber.text(foreign) == WITHHELD, foreign
    # The key of an object is the name of a field: camel case is kept if its parts are words
    assert scrubber.data({"agentRuntimeVersion": "1", "lastUpdatedAt": "2026-11-22"}) == {
        "agentRuntimeVersion": "1",
        "lastUpdatedAt": "2026-11-22",
    }
    assert scrubber.data({"zx81Field": 1, "qj7Field": 2}) == {WITHHELD: 1, f"{WITHHELD} (2)": 2}


def test_only_the_documentation_account_ids_stay_as_numbers() -> None:
    scrubber = _scrubber(scrub.FIXTURE)
    assert scrubber.text("123456789012 111122223333 444455556666") == (
        "123456789012 111122223333 444455556666"
    )
    assert scrubber.text(f"{OTHER_ACCOUNT}") == "111122223333"
    # A number in JSON can be an account id too
    cleaned = scrubber.data({"owner": int(OTHER_ACCOUNT), "size": 1234, "bytes": 1732180000000})
    assert cleaned == {"owner": "111122223333", "size": 1234, "bytes": "<digits>"}
    assert OTHER_ACCOUNT not in scrubber.render({"owner": int(OTHER_ACCOUNT)})


def test_the_vocabulary_is_the_kits_own_files_and_nothing_a_run_left_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from labkit import allow

    files = allow.corpus_files()
    assert len(files) >= 25
    names = {path.relative_to(allow.KIT_DIR).as_posix() for path in files}
    assert {"labkit/words.txt", "cloudformation/vulnerable.yml", "RUNBOOK.md"} <= names
    for name in names:
        assert not name.endswith((".tfstate", ".tfplan", ".log")), name
    # A file that is not one of the kit's is never read, wherever it lies
    kit = tmp_path / "kit"
    for folder in ("labkit", "terraform/vulnerable", "cloudformation"):
        (kit / folder).mkdir(parents=True)
    (kit / "labkit" / "words.txt").write_text("alpha beta", encoding="utf-8")
    (kit / "terraform" / "vulnerable" / "terraform.tfstate").write_text("zx81", encoding="utf-8")
    (kit / "cloudformation" / "leftover.yml").write_text("qj7secret", encoding="utf-8")
    (kit / "transcript.json").write_text("zx81", encoding="utf-8")
    monkeypatch.setattr(allow, "KIT_DIR", kit)
    assert [path.name for path in allow.corpus_files()] == ["words.txt"]
    # Letters with digits are never taken from the files: a document may quote a secret
    found = allow.vocabulary_of(["the secret hunter2 and the id zx81 stand in a document"])
    assert "hunter" not in found.words and "zx" not in found.words
    assert found.words >= {"the", "secret", "document"}
    assert "hunter2" not in allow.LETTERS_AND_DIGITS


def test_what_the_command_line_holds_is_kept_and_nothing_longer() -> None:
    scrubber = scrub.Scrubber(known=("blog7", "/Volumes/Lab7/runs"))
    line = "run blog7, files in /Volumes/Lab7/runs/blog7/transcripts/zx81.json"
    assert scrubber.text(line) == line.replace("zx81.json", WITHHELD)
    unknown = _scrubber().text(line)
    assert "blog7" not in unknown and "Lab7" not in unknown and "zx81" not in unknown
    assert scrubber.text("blog7x xblog7 /Volumes/Lab7/runsX") == (
        f"{WITHHELD} {WITHHELD} /{WITHHELD}/{WITHHELD}/{WITHHELD}"
    )
    # What names the caller is never "known", whatever the command line says
    named = scrub.Scrubber(
        account=ACCOUNT, caller_texts=(fake_tools.CALLER_ROLE,), known=(fake_tools.CALLER_ROLE,)
    )
    assert fake_tools.CALLER_ROLE not in named.text(f"run by {fake_tools.CALLER_ROLE}")


def test_scrubbing_twice_changes_nothing() -> None:
    scrubber = _scrubber()
    once = scrubber.render(SAMPLE_TRANSCRIPT)
    assert scrubber.render(json.loads(once)) == once
    for _, token in UNFORESEEN:
        text = scrubber.text(f"a {token} b")
        assert scrubber.text(text) == text


def test_nothing_is_written_when_the_second_pass_did_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check afterwards holds the text to the allowlist too, not only to the patterns."""
    from labkit import allow

    scrubber = _scrubber()
    monkeypatch.setattr(allow.Allowlist, "text", lambda self, value: value)
    monkeypatch.setattr(allow.Allowlist, "field_name", lambda self, value: value)
    monkeypatch.setattr(allow.Allowlist, "passes", lambda self, value: "zx81" not in value)
    target = tmp_path / "out.json"
    with pytest.raises(scrub.ScrubError, match="not known to be harmless"):
        scrub.write_scrubbed(target, {"note": "the host zx81.internal"}, scrubber)
    assert not target.exists()
    with pytest.raises(scrub.ScrubError):
        scrubber.render_text("the host zx81.internal")


def test_free_text_from_outside_is_scrubbed_without_knowing_the_account() -> None:
    text = scrub.free_text(
        f"User: {fake_tools.CALLER_ARN} (key {KEY_ID}) may not read account {ACCOUNT} "
        f"or x{ACCOUNT}y at host zx81.internal"
    )
    for planted in (ACCOUNT, fake_tools.CALLER_ROLE, fake_tools.CALLER_SESSION, KEY_ID, "zx81"):
        assert planted not in text, planted
    assert text.startswith("User: arn:aws:sts::<account>:assumed-role/<non-lab-principal> (key")


# -- the probes of the review of 2026-11-23 ---------------------------------------------

# The account of the run and another one, written in groups as a reader may write them
OWN_IN_GROUPS = (
    "999 999 999 999",
    "9999-9999-9999",
    "9999 9999 9999",
    "99999999999 9",
    "9 99999999999",
    "999.999.999.999",
    "9,999,999,999,99",
    "999 - 999 - 999 - 999",
    "99_9999_9999_99",
)
OTHER_IN_GROUPS = ("888 888 888 888", "88888888888 8", "88-8888-888888", "8 8 8 8 8 8 8 8 8 8 8 8")


@pytest.mark.parametrize("grouped", OWN_IN_GROUPS)
def test_the_account_of_the_run_in_groups_is_replaced(grouped: str) -> None:
    scrubber = scrub.Scrubber(account=ACCOUNT, caller_texts=CALLER.identifying_texts())
    line = f"the account is {grouped}, see the console"
    assert scrubber.leaks(line), grouped
    shown = scrubber.text(line)
    assert "<account>" in shown, shown
    assert "99" not in shown, shown
    assert scrubber.leaks(shown) == []
    fixture = scrub.Scrubber(account=ACCOUNT, mode=scrub.FIXTURE).text(line)
    assert "99" not in fixture and "123456789012" in fixture, fixture


@pytest.mark.parametrize("grouped", OTHER_IN_GROUPS)
def test_twelve_digits_in_groups_are_replaced_without_knowing_the_account(grouped: str) -> None:
    line = f"account {grouped} denied"
    assert scrub.Scrubber().leaks(line), grouped
    shown = scrub.free_text(line)
    assert "88" not in shown and "<account>" in shown, shown
    assert scrub.Scrubber(account=ACCOUNT).leaks(shown) == []
    with pytest.raises(scrub.ScrubError, match="twelve digits in groups"):
        scrub.Scrubber()._checked(line, strangers=False)


@pytest.mark.parametrize(
    "kept",
    [
        "to be torn down by 2026-11-23T10:00:00Z",
        "2026-11-23 10:00:00",
        "boto3 1.44.9 on python 3.12.16",
        "about $0.0011 per hour, $0.027 per day",
        "Plan: 14 to add, 0 to change, 0 to destroy.",
        "id 00000000-0000-4000-8000-aaaa00000001",
        "the documentation account 1234 5678 9012",
        "1 2 3 4 5",
    ],
)
def test_what_merely_holds_digits_in_groups_is_kept(kept: str) -> None:
    scrubber = scrub.Scrubber(account=ACCOUNT, mode=scrub.FIXTURE, known=("r1a",))
    assert scrubber.leaks(kept) == []
    assert scrubber.text(kept) == kept


def test_a_lab_name_passes_only_as_a_name_the_kit_creates() -> None:
    from labkit import allow, naming

    allowlist = allow.Allowlist(("r1a",))
    names = naming.Names("r1a")
    # Every name the kit creates, with what a service appends to it
    for name in sorted(allow.template_names()) + ["passrole_ci"]:
        for shown in (f"{names.prefix}{name}", f"{names.prefix}{name}-AbC0000000"):
            assert allowlist.passes(shown), shown
    assert allowlist.passes(
        f"/aws/bedrock-agentcore/runtimes/{names.runtime('agent_a')}-RtA0000000-DEFAULT"
    )
    assert allowlist.passes(names.stack)
    assert allowlist.passes("tc-lab-runtime-invoke-agent_b-0123456789abcdef01234567")
    assert allowlist.passes("tc-lab-00000000-0000-4000-8000-aaaa00000001")
    assert allowlist.passes("tc-lab-marker")
    # What only has the shape: any tail after the run's prefix, and after tc-lab-
    tail = "Zq9" * 32
    for probe in (
        f"{names.prefix}{tail}",
        f"tc_aclab_zzz_{tail}",
        f"tc-lab-{tail}",
        f"{names.prefix}agent_a-{tail}",
        f"{names.prefix}johnsmith",
        "tc-lab-johnsmith",
        "tc-lab-runtime-invoke-agent_b-0123456789abcdef0123456789abcdef",
        "tc-lab-runtime-invoke-someone-0123456789abcdef01234567",
    ):
        assert not allowlist.passes(probe), probe
        assert allowlist.text(probe).count("<withheld>") >= 1, probe
    # The account of the run cut in two beside a name of the lab is still the account
    assert "999999" not in scrub.Scrubber(account=ACCOUNT, known=("r1a",)).text(
        f"{names.prefix}agent_a {ACCOUNT[:6]} {ACCOUNT[6:]}"
    )


def test_the_names_of_the_lab_are_read_from_the_templates() -> None:
    from labkit import allow, naming

    names = naming.Names("r1a")
    made = {
        *(names.runtime(agent) for agent in naming.AGENTS),
        *(names.repository(agent) for agent in naming.AGENTS),
        *(names.memory(agent) for agent in naming.AGENTS),
        names.interpreter,
        names.interpreter_secret,
        names.passrole_secret,
        *names.roles,
    }
    assert {f"{names.prefix}{name}" for name in allow.template_names()} == made
    # Both dialects write the same names
    per_dialect = [
        {
            found
            for path in allow.KIT_DIR.glob(pattern)
            for found in written.findall(path.read_text(encoding="utf-8"))
        }
        for pattern, written in allow._TEMPLATE_NAMES
    ]
    assert per_dialect[0] == per_dialect[1] == set(allow.template_names())
    assert allow.proof_names() == {
        proof["name"]
        for proof in json.loads(
            (allow.KIT_DIR / "proofs" / "expected.json").read_text(encoding="utf-8")
        )["proofs"]
    }

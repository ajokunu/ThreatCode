"""Tests for ``scripts/record_iam_oracle.py``.

No test here reaches AWS. Where the recorder runs, a stand-in named ``aws``
(``fake_aws.py``) is first on PATH, logs how it was called and answers from a
plan the test wrote. The cases come from the committed ``cases.json``; the
corpus behind that file has its own tests in ``test_iam_oracle_corpus.py``.
"""

from __future__ import annotations

import ast
import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from tests.test_scripts import fake_aws
from tests.test_scripts.conftest import FakeAws, needs_a_launcher
from tests.test_scripts.loading import SCRIPTS_DIR, load_script

oracle = load_script("record_iam_oracle")

SCRIPT = SCRIPTS_DIR / "record_iam_oracle.py"
COMMITTED_CASES = Path(__file__).resolve().parents[1] / "fixtures" / "iam_oracle" / "cases.json"
CORPUS = oracle.load_cases(COMMITTED_CASES)
BY_ID = {case.id: case for case in CORPUS}
PROFILE = "oracle-test"
SMALL = (
    "basic-s3-object-allow-one",
    "basic-dynamodb-allow-one",
    "structure-star-wide-policy",
    "condition-string-equals-allow-met",
    "resource-policy-s3-user-allow-caller",
)
ROLE_CALLER = "arn:aws:iam::123456789012:role/oracle-caller"
OWNER = "arn:aws:iam::123456789012:root"


def few(*ids: str) -> list[Any]:
    return [BY_ID[case_id] for case_id in ids]


def cases_file(fixture_dir: Path) -> Path:
    return fixture_dir / oracle.CASES_NAME


def recorded_file(fixture_dir: Path) -> Path:
    return fixture_dir / oracle.RECORDED_NAME


def put_cases(fixture_dir: Path, cases: list[Any]) -> None:
    oracle.write_cases(cases_file(fixture_dir), cases)


def recorded(fixture_dir: Path) -> dict[str, Any]:
    outcomes, _ = oracle.load_recorded(recorded_file(fixture_dir))
    return {outcome.case_id: outcome for outcome in outcomes}


def run_record(fixture_dir: Path, **options: Any) -> int:
    """Run the recorder on the two files of ``fixture_dir``."""
    code: int = oracle.record(
        cases_file(fixture_dir), recorded_file(fixture_dir), PROFILE, **options
    )
    return code


def record(fixture_dir: Path, **options: Any) -> list[float]:
    """Run the recorder without sleeping; returns the delays it asked for."""
    delays: list[float] = []
    assert run_record(fixture_dir, sleep=delays.append, jitter=lambda: 0.5, **options) == 0
    return delays


def backoff(delays: list[float]) -> list[float]:
    """The delays that are retries, without the short pause between cases."""
    return [delay for delay in delays if delay >= 1]


def error(code: str, message: str = "something went wrong", **more: Any) -> dict[str, Any]:
    return {"error": code, "message": message, **more}


def everything_written(root: Path, *skip: Path) -> str:
    """The text of every file under ``root``, except the stand-in's own directories."""
    parts = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not any(parent in path.parents for parent in skip):
            parts.append(path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def stand_in_outcome(case: Any) -> Any:
    """What the recorder stores for a case when the stand-in answers it."""
    answer = fake_aws.answer(case.request(), "ok")
    answers = oracle.parse_simulation(case, json.dumps(answer).encode())
    return oracle.Outcome(case.id, case.digest(), oracle.EVALUATED, answers=answers)


# --------------------------------------------------------------------------


class TestCases:
    def test_the_hash_covers_what_is_sent_and_nothing_else(self) -> None:
        case = CORPUS[0]
        assert dataclasses.replace(case, note="another note").digest() == case.digest()
        assert dataclasses.replace(case, features=("deny",)).digest() == case.digest()
        caveat = oracle.Caveat("all", "a reason", "https://docs.aws.amazon.com/")
        assert dataclasses.replace(case, caveat=caveat).digest() == case.digest()
        assert dataclasses.replace(case, resources=case.resources[:1]).digest() != case.digest()
        assert dataclasses.replace(case, identity=(*case.identity, "x")).digest() != case.digest()
        assert re.fullmatch(r"[a-p]{64}", case.digest())

    @pytest.mark.parametrize(
        ("change", "problem"),
        [
            ({"id": "Not_Lower"}, "the id must"),
            ({"features": ()}, "features must"),
            ({"features": ("Not Lower",)}, "features must"),
            ({"identity": ()}, "at least one policy"),
            ({"identity": ("caf\u00e9",)}, "printable ASCII"),
            ({"actions": ("s3:Get*",)}, "no wildcard"),
            ({"actions": ("s3:GetObject", "iam:PassRole")}, "one service"),
            ({"actions": ("s3:GetObject", "s3:GetObject")}, "listed twice"),
            ({"actions": tuple(f"s3:Action{n}" for n in range(11))}, "1 to 10 actions"),
            ({"resources": ("*", "arn:aws:s3:::oracle-data/x")}, "on its own"),
            ({"resources": ()}, "1 to"),
            ({"resources": tuple(f"arn:aws:s3:::b/{n}" for n in range(11))}, "1 to 10 resources"),
            ({"resources": ("arn:aws:s3:::b/a b",)}, "without spaces"),
            ({"resource_policy": "{}"}, "needs a caller"),
            ({"caller_arn": "arn:aws:sts::123456789012:assumed-role/x/y"}, "user or role"),
            ({"caller_arn": "arn:aws:iam::123456789012:group/admins"}, "user or role"),
            ({"resource_owner": "123456789012"}, "account root"),
            ({"context": (oracle.ContextEntry("k", ("v",), "string"),)}, "context entry"),
            ({"context": (oracle.ContextEntry("aws:Thing", ("v",), "text"),)}, "context entry"),
            ({"context": (oracle.ContextEntry("aws:Thing", (), "string"),)}, "context entry"),
            (
                {
                    "context": (
                        oracle.ContextEntry("aws:Thing", ("v",), "string"),
                        oracle.ContextEntry("AWS:THING", ("w",), "string"),
                    )
                },
                "supplied twice",
            ),
            ({"caveat": oracle.Caveat("some", "why", "where")}, "caveat needs"),
            ({"identity": ("x" * 100_001,)}, "longer than"),
            ({"identity": ('{"Resource":"arn:aws:s3:::b-999999999999"}',)}, "digits in a row"),
            ({"note": "see AKIAIOSFODNN7EXAMPLE"}, "access key id"),
        ],
    )
    def test_a_case_that_breaks_a_rule_is_refused(
        self, change: dict[str, Any], problem: str
    ) -> None:
        broken = dataclasses.replace(BY_ID["basic-s3-object-allow-one"], **change)
        assert any(problem in found for found in oracle.case_problems(broken))

    def test_the_committed_cases_break_no_rule(self) -> None:
        assert len(BY_ID) == len(CORPUS) > 400
        for case in CORPUS:
            assert oracle.case_problems(case) == [], case.id


class TestScrubber:
    @pytest.mark.parametrize("account", sorted(oracle.DOCUMENTATION_ACCOUNT_IDS))
    def test_documentation_account_ids_pass(self, account: str) -> None:
        assert oracle.identifying_marks(f"arn:aws:iam::{account}:role/x") == []

    @pytest.mark.parametrize(
        ("text", "mark"),
        [
            ("arn:aws:iam::210987654321:role/x", "12 digits in a row"),
            ("x1234567890123y", "13 digits in a row"),
            ("1234567890120", "13 digits in a row"),
            ("key AKIAIOSFODNN7EXAMPLE", "access key id"),
            ("ASIAZZZZZZZZZZZZZZZZ", "access key id"),
            ("AROAFAKEFAKEFAKEFAKE1:session", "access key id or IAM unique id"),
            ("AIDAFAKEFAKEFAKEFAKE1", "IAM unique id"),
            ('{"UserId": "x"}', "caller identity field"),
            ('{"Account" : "x"}', "caller identity field"),
            ('{"Arn":"x"}', "caller identity field"),
            ("arn:aws:sts::123456789012:assumed-role/Admin/me", "session or caller ARN"),
            ("AWSReservedSSO_AdministratorAccess_0123456789abcdef", "session or caller ARN"),
            ("someone@example.com", "email address"),
        ],
    )
    def test_identifying_text_is_named_without_being_repeated(self, text: str, mark: str) -> None:
        found = oracle.identifying_marks(text)
        assert any(mark in line for line in found), found
        for line in found:
            assert text not in line
            assert not re.search(r"[0-9]{12}", line)
        with pytest.raises(oracle.ScrubError):
            oracle.assert_scrubbed(text, "a test")

    def test_long_runs_of_ordinary_characters_are_scanned_in_linear_time(self) -> None:
        # Each of these would take minutes if a pattern rescanned the run from every offset
        for run in ("x" * 400_000, "x@" * 200_000, "1" * 11 + "x", "AKIA" * 100_000):
            started = time.perf_counter()
            oracle.identifying_marks(run * (1 if len(run) > 100 else 30_000))
            assert time.perf_counter() - started < 5

    def test_ordinary_recorded_text_passes(self) -> None:
        outcome = stand_in_outcome(BY_ID["basic-s3-object-allow-one"])
        text = oracle.render_recorded([outcome], "2026-01-01")
        assert oracle.identifying_marks(text) == []

    def test_a_digest_can_never_look_like_an_account_id(self) -> None:
        for number in range(500):
            digest = oracle.content_digest(str(number))
            assert re.fullmatch(r"[a-p]{64}", digest)
        assert oracle.content_digest("a") != oracle.content_digest("b")

    def test_the_writer_refuses_before_it_touches_the_file(self, fixture_dir: Path) -> None:
        path = recorded_file(fixture_dir)
        good = stand_in_outcome(BY_ID["basic-s3-object-allow-one"])
        oracle.write_recorded(path, [good], "2026-01-01")
        before = path.read_bytes()
        for leak in (
            "arn:aws:s3:::b-999999999999/x",
            fake_aws.FOREIGN_KEY_ID,
            fake_aws.FOREIGN_ARN,
        ):
            verdict = oracle.Verdict(leak, "allowed")
            bad = dataclasses.replace(
                good,
                answers=(
                    oracle.ActionAnswer(verdict=good.answers[0].verdict, resources=(verdict,)),
                ),
            )
            with pytest.raises(oracle.ScrubError):
                oracle.write_recorded(path, [good, bad], "2026-01-01")
            assert path.read_bytes() == before
            assert not list(fixture_dir.glob("*.partial"))

    def test_reading_a_file_scrubs_it_too(self) -> None:
        text = oracle.render_recorded([], "2026-01-01").replace("2026-01-01", "999999999999")
        with pytest.raises(oracle.ScrubError):
            oracle.parse_recorded(text)
        cases = oracle.render_cases(CORPUS[:1]).replace("123456789012", "999999999999")
        with pytest.raises(oracle.ScrubError):
            oracle.parse_cases(cases)

    def test_printing_withholds_a_line_that_identifies(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        oracle.say("account 999999999999 is here")
        oracle.say("an ordinary line")
        shown = capsys.readouterr().out
        assert "999999999999" not in shown
        assert "withheld" in shown and "an ordinary line" in shown


class TestAllowlist:
    def test_exactly_two_operations_can_be_built(self) -> None:
        assert oracle._ALLOWED_OPERATIONS == (
            ("sts", "get-caller-identity"),
            ("iam", "simulate-custom-policy"),
        )
        assert oracle.aws_command("sts", "get-caller-identity", PROFILE) == [
            "aws",
            "sts",
            "get-caller-identity",
            "--profile",
            PROFILE,
            "--output",
            "json",
            "--no-paginate",
        ]

    def test_the_simulator_command_is_exactly_the_documented_one(self) -> None:
        case = oracle.Case(
            id="every-parameter",
            features=("allow",),
            identity=('{"Statement":[]}', '{"Statement":{}}'),
            actions=("s3:GetObject", "s3:PutObject"),
            resources=("arn:aws:s3:::oracle-data/x", "arn:aws:s3:::oracle-data/y"),
            boundary='{"Statement":[1]}',
            resource_policy='{"Statement":[2]}',
            caller_arn=ROLE_CALLER,
            resource_owner=OWNER,
            context=(
                oracle.ContextEntry("aws:TagKeys", ("team", "env"), "stringList"),
                oracle.ContextEntry("aws:SecureTransport", ("true",), "boolean"),
            ),
        )
        command = oracle.aws_command("iam", "simulate-custom-policy", PROFILE, case.payload())
        assert command == [
            "aws",
            "iam",
            "simulate-custom-policy",
            "--profile",
            PROFILE,
            "--output",
            "json",
            "--no-paginate",
            "--cli-input-json",
            case.payload(),
        ]
        # The parameter names and shapes of the AWS CLI reference
        assert json.loads(case.payload()) == {
            "PolicyInputList": ['{"Statement":[]}', '{"Statement":{}}'],
            "PermissionsBoundaryPolicyInputList": ['{"Statement":[1]}'],
            "ActionNames": ["s3:GetObject", "s3:PutObject"],
            "ResourceArns": ["arn:aws:s3:::oracle-data/x", "arn:aws:s3:::oracle-data/y"],
            "ResourcePolicy": '{"Statement":[2]}',
            "ResourceOwner": "arn:aws:iam::123456789012:root",
            "CallerArn": "arn:aws:iam::123456789012:role/oracle-caller",
            "ContextEntries": [
                {
                    "ContextKeyName": "aws:TagKeys",
                    "ContextKeyValues": ["team", "env"],
                    "ContextKeyType": "stringList",
                },
                {
                    "ContextKeyName": "aws:SecureTransport",
                    "ContextKeyValues": ["true"],
                    "ContextKeyType": "boolean",
                },
            ],
        }

    def test_optional_parameters_are_left_out_when_a_case_has_none(self) -> None:
        request = BY_ID["basic-s3-object-allow-one"].request()
        assert list(request) == ["PolicyInputList", "ActionNames", "ResourceArns"]

    @pytest.mark.parametrize(
        ("service", "operation"),
        [
            ("iam", "list-users"),
            ("iam", "simulate-principal-policy"),
            ("iam", "get-account-authorization-details"),
            ("iam", "create-access-key"),
            ("sts", "assume-role"),
            ("sts", "get-session-token"),
            ("s3", "ls"),
            ("configure", "export-credentials"),
            ("IAM", "simulate-custom-policy"),
            ("iam", "Simulate-Custom-Policy"),
            ("iam", "simulate-custom-policy "),
            ("iam", "simulate-custom-policy\n"),
            ("iam", "simulate-custom-policy; id"),
            ("iam", "simulate-custom-policy && id"),
            ("iam", "simulate-custom-policy --debug"),
            ("iam;id", "simulate-custom-policy"),
            ("$(id)", "simulate-custom-policy"),
            ("../iam", "simulate-custom-policy"),
            ("sts", "get-caller-identity|cat"),
            ("sts", "`id`"),
            ("", ""),
        ],
    )
    def test_any_other_operation_is_refused(self, service: str, operation: str) -> None:
        with pytest.raises(oracle.OperationNotAllowedError):
            oracle.aws_command(service, operation, PROFILE, "{}")
        with pytest.raises(oracle.OperationNotAllowedError):
            oracle.aws_command(service, operation, PROFILE)

    @pytest.mark.parametrize(
        "profile",
        [
            "",
            "-x",
            "--debug",
            "a b",
            "a;b",
            "a&b",
            "a|b",
            "a>b",
            "a<b",
            "$(id)",
            "`id`",
            "$HOME",
            "a*",
            "a?",
            "~root",
            "../x",
            "a/b",
            "a\\b",
            "a\nb",
            "a'b",
            'a"b',
            "a(b)",
            "a{b}",
            "a!b",
            "a#b",
            "x" * 129,
        ],
    )
    def test_a_profile_that_is_not_a_plain_name_is_refused(self, profile: str) -> None:
        for operation in oracle._ALLOWED_OPERATIONS:
            with pytest.raises(oracle.OperationNotAllowedError):
                oracle.aws_command(*operation, profile, "{}" if operation[0] == "iam" else None)
        with pytest.raises(oracle.OperationNotAllowedError):
            oracle.AwsCli(profile)

    @pytest.mark.parametrize(
        "profile", ["default", "oracle-test", "sso.admin_1", "a@b+c=d", "9lives"]
    )
    def test_a_plain_profile_name_is_accepted(self, profile: str) -> None:
        assert oracle.aws_command("sts", "get-caller-identity", profile)[3:5] == [
            "--profile",
            profile,
        ]

    @pytest.mark.parametrize(
        "cli_input", [None, "", "file:///etc/passwd", "http://example.com/x", "[]", " {}", "x{}"]
    )
    def test_the_simulator_input_has_to_be_one_json_object(self, cli_input: str | None) -> None:
        with pytest.raises(oracle.OperationNotAllowedError):
            oracle.aws_command("iam", "simulate-custom-policy", PROFILE, cli_input)

    def test_the_preflight_takes_no_input(self) -> None:
        with pytest.raises(oracle.OperationNotAllowedError):
            oracle.aws_command("sts", "get-caller-identity", PROFILE, "{}")

    @needs_a_launcher
    def test_no_test_here_can_reach_the_real_aws_cli(self, fixture_dir: Path) -> None:
        # Without the stand-in, the name aws leads to a guard that only fails
        found = shutil.which("aws")
        assert found is not None
        assert "without the stand-in" in Path(found).read_text(encoding="utf-8")
        put_cases(fixture_dir, few(SMALL[0]))
        with pytest.raises(oracle.AwsRefusedError, match="an error without a recognizable code"):
            record(fixture_dir)
        assert not recorded_file(fixture_dir).exists()

    @needs_a_launcher
    def test_the_stand_in_is_what_the_recorder_starts(self, aws: FakeAws) -> None:
        found = shutil.which("aws")
        assert found is not None and Path(found).parent.name == "bin"
        assert "fake_aws.py" in Path(found).read_text(encoding="utf-8")
        assert aws.calls() == []

    @needs_a_launcher
    def test_a_refused_operation_starts_no_process(self, aws: FakeAws) -> None:
        cli = oracle.AwsCli(PROFILE)
        for operation in (
            ("iam", "list-users"),
            ("sts", "assume-role"),
            ("iam", "simulate-custom-policy;id"),
        ):
            with pytest.raises(oracle.OperationNotAllowedError):
                cli._run(operation, "{}")
        with pytest.raises(oracle.OperationNotAllowedError):
            cli._run(oracle.SIMULATE, "file:///etc/passwd")
        assert cli.calls == 0
        assert aws.calls() == []


class TestSource:
    """What the script may import and call, checked on its syntax tree."""

    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))

    @staticmethod
    def _imports(tree: ast.AST) -> set[str | None]:
        imported: set[str | None] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)
        return imported

    def test_only_these_standard_library_modules_are_imported(self) -> None:
        # No boto3, botocore, urllib, httpx, requests or socket: AWS is reached through
        # the aws executable alone
        assert self._imports(self.tree) == {
            "__future__",
            "argparse",
            "collections.abc",
            "dataclasses",
            "datetime",
            "hashlib",
            "json",
            "os",
            "pathlib",
            "random",
            "re",
            "subprocess",
            "sys",
            "time",
            "typing",
            "iam_oracle_corpus",
        }
        names = {node.id for node in ast.walk(self.tree) if isinstance(node, ast.Name)}
        assert not names & {"__import__", "importlib", "eval", "exec", "compile", "open"}

    def test_the_corpus_is_imported_by_generate_and_by_nothing_else(self) -> None:
        assert isinstance(self.tree, ast.Module)
        holders = [
            node.name
            for node in self.tree.body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef))
            and "iam_oracle_corpus" in self._imports(node)
        ]
        assert holders == ["generate"]
        top_level = [
            node for node in self.tree.body if isinstance(node, (ast.Import, ast.ImportFrom))
        ]
        assert "iam_oracle_corpus" not in self._imports(ast.Module(body=top_level, type_ignores=[]))
        uses = [
            node
            for node in ast.walk(self.tree)
            if isinstance(node, ast.Name) and node.id == "iam_oracle_corpus"
        ]
        generate = next(
            node
            for node in self.tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "generate"
        )
        inside = [node for node in ast.walk(generate) if isinstance(node, ast.Name)]
        assert uses and all(any(use is node for node in inside) for use in uses)

    def _attributes_of(self, module: str) -> set[str]:
        return {
            node.attr
            for node in ast.walk(self.tree)
            if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == module
        }

    def test_one_call_starts_a_process_and_it_uses_no_shell(self) -> None:
        assert self._attributes_of("subprocess") == {"run", "PIPE", "DEVNULL", "TimeoutExpired"}
        runs = [
            node
            for node in ast.walk(self.tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "run"
        ]
        assert len(runs) == 1
        keywords = {keyword.arg for keyword in runs[0].keywords}
        assert keywords == {"stdin", "stdout", "stderr", "env", "timeout", "check"}
        # The command is the list aws_command returned, and nothing else
        assert [ast.unparse(argument) for argument in runs[0].args] == ["command"]

    def test_the_operating_system_is_used_for_files_and_the_environment_only(self) -> None:
        assert self._attributes_of("os") == {"environ", "fsync", "replace"}

    def test_the_recording_has_one_writer(self) -> None:
        writers = [
            node
            for node in ast.walk(self.tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_write_atomically"
        ]
        assert len(writers) == 2  # one for each file, both after assert_scrubbed
        source = SCRIPT.read_text(encoding="utf-8")
        body = source[
            source.index("def write_recorded") : source.index(
                "# ---", source.index("def write_recorded")
            )
        ]
        assert body.index("assert_scrubbed(text, RECORDED_NAME)") < body.index("_write_atomically")


@needs_a_launcher
class TestRecord:
    def test_every_case_is_asked_once_and_answered(self, aws: FakeAws, fixture_dir: Path) -> None:
        cases = few(*SMALL)
        put_cases(fixture_dir, cases)
        record(fixture_dir)
        assert aws.operations() == ["sts get-caller-identity"] + ["iam simulate-custom-policy"] * 5
        assert aws.requests() == [case.request() for case in cases]
        found = recorded(fixture_dir)
        assert list(found) == list(SMALL)
        for case in cases:
            assert found[case.id] == stand_in_outcome(case)
        assert oracle.coverage_problems(cases, list(found.values())) == []
        assert oracle.unanswered_probes(cases, list(found.values())) == []
        answer = found["basic-s3-object-allow-one"].answers[0]
        assert answer.verdict.name == "s3:GetObject"
        assert answer.template == "arn:${Partition}:fake:::${Name}"
        assert answer.resources[0].decision == "allowed"
        assert answer.resources[0].matched == ("PolicyInputList.1",)
        assert answer.resources[3].decision == "implicitDeny"

    def test_the_process_gets_the_documented_arguments(
        self, aws: FakeAws, fixture_dir: Path
    ) -> None:
        cases = few("resource-policy-s3-role-allow-caller")
        put_cases(fixture_dir, cases)
        record(fixture_dir)
        preflight, simulate = aws.calls()
        assert preflight["argv"] == oracle.aws_command("sts", "get-caller-identity", PROFILE)[1:]
        assert (
            simulate["argv"]
            == oracle.aws_command("iam", "simulate-custom-policy", PROFILE, cases[0].payload())[1:]
        )

    def test_only_the_named_profile_can_supply_credentials(
        self, aws: FakeAws, fixture_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AWS_PROFILE", "someone-else")
        monkeypatch.setenv("AWS_DEFAULT_PROFILE", "someone-else")
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", fake_aws.FOREIGN_KEY_ID)
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "not-a-secret")
        monkeypatch.setenv("AWS_SESSION_TOKEN", "not-a-token")
        monkeypatch.setenv("AWS_ROLE_ARN", "arn:aws:iam::999999999999:role/someone-else")
        monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "/nowhere/token")
        monkeypatch.setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://localhost:1/creds")
        monkeypatch.setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/creds")
        monkeypatch.setenv("AWS_MAX_ATTEMPTS", "9")
        monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "false")
        monkeypatch.setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "false")
        put_cases(fixture_dir, few(SMALL[0]))
        record(fixture_dir)
        assert len(aws.calls()) == 2
        for call in aws.calls():
            assert call["argv"][2:4] == ["--profile", PROFILE]
            assert call["environment"] == {
                "AWS_PROFILE": None,
                "AWS_DEFAULT_PROFILE": None,
                "AWS_ACCESS_KEY_ID": None,
                "AWS_SECRET_ACCESS_KEY": None,
                "AWS_SESSION_TOKEN": None,
                "AWS_ROLE_ARN": None,
                "AWS_WEB_IDENTITY_TOKEN_FILE": None,
                "AWS_CONTAINER_CREDENTIALS_FULL_URI": None,
                "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": None,
                # One attempt per process, so that the call cap counts every request
                "AWS_MAX_ATTEMPTS": "1",
                "AWS_PAGER": "",
                "AWS_CLI_ERROR_FORMAT": "json",
                # No instance credentials, and no endpoint but AWS's own
                "AWS_EC2_METADATA_DISABLED": "true",
                "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
            }

    def test_the_child_environment_keeps_everything_else(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AWS_CONFIG_FILE", "/somewhere/config")
        monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "not-a-secret")
        environment = oracle.child_environment()
        assert environment["AWS_CONFIG_FILE"] == "/somewhere/config"
        assert environment["HTTPS_PROXY"] == "http://proxy.example:3128"
        assert environment["PATH"] == os.environ["PATH"]
        assert "AWS_SECRET_ACCESS_KEY" not in environment

    def test_nothing_of_the_preflight_answer_is_kept_or_shown(
        self,
        aws: FakeAws,
        fixture_dir: Path,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        put_cases(fixture_dir, few(*SMALL[:2]))
        record(fixture_dir)
        shown = capsys.readouterr()
        assert "the credentials of the profile work" in shown.out
        written = everything_written(tmp_path, aws.state, tmp_path / "bin")
        assert "basic-s3-object-allow-one" in written
        for secret in fake_aws.IDENTIFYING:
            assert secret not in written
            assert secret not in shown.out
            assert secret not in shown.err
        assert sorted(path.name for path in fixture_dir.iterdir()) == [
            "cases.json",
            "recorded.json",
        ]

    def test_the_file_is_rewritten_after_every_answer(
        self, aws: FakeAws, fixture_dir: Path
    ) -> None:
        put_cases(fixture_dir, few(*SMALL))
        aws.plan("ok", "ok", error("AccessDenied"))
        with pytest.raises(oracle.AwsRefusedError):
            record(fixture_dir)
        assert list(recorded(fixture_dir)) == list(SMALL[:2])

    def test_a_rerun_asks_only_about_what_is_missing(self, aws: FakeAws, fixture_dir: Path) -> None:
        cases = few(*SMALL)
        put_cases(fixture_dir, cases)
        record(fixture_dir, limit=2)
        first = recorded(fixture_dir)
        assert list(first) == list(SMALL[:2])

        aws.forget()
        record(fixture_dir)
        assert aws.requests() == [case.request() for case in cases[2:]]
        second = recorded(fixture_dir)
        assert list(second) == list(SMALL)
        assert [second[case_id] for case_id in SMALL[:2]] == list(first.values())

        aws.forget()
        record(fixture_dir)
        assert aws.calls() == []  # complete: not even the preflight runs

    def test_a_changed_case_is_asked_again_and_a_removed_one_is_dropped(
        self, aws: FakeAws, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cases = few(*SMALL[:3])
        put_cases(fixture_dir, cases)
        record(fixture_dir)
        changed = dataclasses.replace(cases[1], resources=cases[1].resources[:2])
        renoted = dataclasses.replace(cases[0], note="reworded, same request")
        put_cases(fixture_dir, [renoted, changed])
        aws.forget()
        capsys.readouterr()
        record(fixture_dir)
        assert aws.requests() == [changed.request()]
        found = recorded(fixture_dir)
        assert list(found) == [cases[0].id, changed.id]
        assert found[changed.id].digest == changed.digest()
        assert "2 recorded answers out of date and dropped" in capsys.readouterr().out

    def test_an_answer_whose_case_is_gone_is_dropped_without_a_call(
        self, aws: FakeAws, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cases = few(*SMALL[:3])
        put_cases(fixture_dir, cases)
        record(fixture_dir)
        kept = recorded(fixture_dir)
        text = recorded_file(fixture_dir).read_text(encoding="utf-8")
        recorded_file(fixture_dir).write_text(text.replace(oracle._today(), "2026-01-02"))
        put_cases(fixture_dir, cases[:2])
        assert oracle.check(cases_file(fixture_dir), recorded_file(fixture_dir)) == 1
        aws.forget()
        capsys.readouterr()
        record(fixture_dir)
        assert aws.calls() == []
        assert "1 recorded answers out of date and dropped, 0 to ask" in capsys.readouterr().out
        outcomes, recorded_on = oracle.load_recorded(recorded_file(fixture_dir))
        assert outcomes == [kept[SMALL[0]], kept[SMALL[1]]]
        # Nothing was recorded in this run, so the day of the recording stands
        assert recorded_on == "2026-01-02"
        assert oracle.check(cases_file(fixture_dir), recorded_file(fixture_dir)) == 0

    def test_an_answer_that_is_on_file_twice_is_kept_once(
        self, aws: FakeAws, fixture_dir: Path
    ) -> None:
        cases = few(*SMALL[:2])
        put_cases(fixture_dir, cases)
        twice = [stand_in_outcome(cases[0]), stand_in_outcome(cases[1]), stand_in_outcome(cases[0])]
        oracle.write_recorded(recorded_file(fixture_dir), twice, "2026-01-02")
        assert oracle.check(cases_file(fixture_dir), recorded_file(fixture_dir)) == 1
        record(fixture_dir)
        assert aws.calls() == []
        assert oracle.load_recorded(recorded_file(fixture_dir))[0] == twice[:2]

    @pytest.mark.parametrize(
        ("code", "style"),
        [
            ("Throttling", "legacy"),
            ("Throttling", "json"),
            ("ServiceFailure", "enhanced"),
            ("RequestTimeout", "legacy"),
        ],
    )
    def test_throttling_and_server_errors_are_retried_with_backoff(
        self, aws: FakeAws, fixture_dir: Path, code: str, style: str
    ) -> None:
        put_cases(fixture_dir, few(*SMALL[:2]))
        aws.plan(error(code, "Rate exceeded", format=style), error(code, format=style), "ok")
        delays = record(fixture_dir)
        assert backoff(delays) == [2.0, 4.0]
        assert len(aws.requests()) == 4
        assert aws.requests()[0] == aws.requests()[1] == aws.requests()[2]
        assert list(recorded(fixture_dir)) == list(SMALL[:2])

    def test_backoff_doubles_and_carries_jitter(self, aws: FakeAws, fixture_dir: Path) -> None:
        put_cases(fixture_dir, few(SMALL[0]))
        aws.plan(*[error("Throttling")] * 4, "ok")
        delays: list[float] = []
        jitter = iter([0.0, 0.25, 0.75, 0.999])
        run_record(fixture_dir, sleep=delays.append, jitter=lambda: next(jitter))
        assert delays == [2 * 0.5, 4 * 0.75, 8 * 1.25, 16 * 1.499]

    def test_at_most_four_retries_then_the_run_stops(
        self, aws: FakeAws, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        put_cases(fixture_dir, few(*SMALL[:3]))
        aws.plan("ok", *[error("Throttling")] * 9)
        delays: list[float] = []
        with pytest.raises(oracle.RetriesExhaustedError) as stopped:
            run_record(fixture_dir, sleep=delays.append, jitter=lambda: 0.5)
        assert backoff(delays) == [2.0, 4.0, 8.0, 16.0]
        assert len(aws.requests()) == 1 + 5
        assert "error code Throttling" in str(stopped.value)
        assert SMALL[1] in str(stopped.value)
        assert list(recorded(fixture_dir)) == [SMALL[0]]

    @pytest.mark.parametrize(
        "code",
        [
            "AccessDenied",
            "InvalidClientTokenId",
            "SignatureDoesNotMatch",
            "UnrecognizedClientException",
        ],
    )
    def test_an_authorization_error_is_never_retried(
        self, aws: FakeAws, fixture_dir: Path, code: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        put_cases(fixture_dir, few(*SMALL[:2]))
        message = (
            f"User: {fake_aws.FOREIGN_ARN} is not authorized to perform: iam:SimulateCustomPolicy"
        )
        aws.plan(error(code, message))
        delays: list[float] = []
        with pytest.raises(oracle.AwsRefusedError) as stopped:
            run_record(fixture_dir, sleep=delays.append, jitter=lambda: 0.5)
        assert delays == []
        assert len(aws.requests()) == 1
        assert f"error code {code}" in str(stopped.value)
        shown = capsys.readouterr()
        for secret in (*fake_aws.IDENTIFYING, "not authorized"):
            assert secret not in str(stopped.value)
            assert secret not in shown.out + shown.err
        assert not (recorded_file(fixture_dir)).exists()

    def test_an_error_nobody_recognizes_stops_the_run(
        self, aws: FakeAws, fixture_dir: Path
    ) -> None:
        put_cases(fixture_dir, few(*SMALL[:2]))
        aws.plan(error("SomethingNew"))
        with pytest.raises(oracle.AwsRefusedError) as stopped:
            record(fixture_dir)
        assert "error code SomethingNew" in str(stopped.value)
        assert len(aws.requests()) == 1

    @pytest.mark.parametrize(
        ("code", "style"),
        [
            ("InvalidInput", "legacy"),
            ("InvalidInput", "json"),
            ("InvalidInput", "enhanced"),
            ("MalformedPolicyDocument", "legacy"),
            ("ValidationError", "json"),
            ("ParamValidation", "json"),
        ],
    )
    def test_a_request_aws_will_not_take_is_recorded_as_such(
        self, aws: FakeAws, fixture_dir: Path, code: str, style: str
    ) -> None:
        put_cases(fixture_dir, few(*SMALL[:3]))
        aws.plan("ok", error(code, "Syntax errors in policy.", format=style))
        delays = record(fixture_dir)
        assert backoff(delays) == []
        assert len(aws.requests()) == 3  # asked once, and the run went on
        found = recorded(fixture_dir)
        refused = found[SMALL[1]]
        assert (refused.kind, refused.error_code) == (oracle.REJECTED, code)
        assert refused.error_message == "Syntax errors in policy."
        assert refused.answers == ()
        assert found[SMALL[2]].kind == oracle.EVALUATED
        assert oracle.coverage_problems(few(*SMALL[:3]), list(found.values())) == []

    def test_a_refusal_message_that_identifies_is_withheld(
        self, aws: FakeAws, fixture_dir: Path
    ) -> None:
        put_cases(fixture_dir, few(SMALL[0]))
        aws.plan(error("InvalidInput", f"Policy of {fake_aws.FOREIGN_ARN} in 999999999999 is bad"))
        record(fixture_dir)
        refused = recorded(fixture_dir)[SMALL[0]]
        assert (refused.error_code, refused.error_message) == ("InvalidInput", None)
        assert "999999999999" not in (recorded_file(fixture_dir)).read_text(encoding="utf-8")

    def test_a_policy_aws_cannot_evaluate_is_retried_once_then_recorded(
        self, aws: FakeAws, fixture_dir: Path
    ) -> None:
        put_cases(fixture_dir, few(*SMALL[:2]))
        aws.plan(
            error("PolicyEvaluation", "could not evaluate"), error("PolicyEvaluation", "still not")
        )
        delays = record(fixture_dir)
        assert backoff(delays) == [2.0]
        assert len(aws.requests()) == 3
        found = recorded(fixture_dir)
        assert (found[SMALL[0]].kind, found[SMALL[0]].error_code) == (
            oracle.REJECTED,
            "PolicyEvaluation",
        )
        assert found[SMALL[1]].kind == oracle.EVALUATED

    @pytest.mark.parametrize(
        "step",
        [
            error("ExpiredToken", "The security token included in the request is expired"),
            error("ExpiredTokenException", "expired", format="json"),
            error("RequestExpired", "Request has expired", format="enhanced"),
            error(
                "x",
                "Error when retrieving token from sso: Token has expired and refresh failed",
                format="bare",
                exit=255,
            ),
            error(
                "x",
                "The SSO session associated with this profile is invalid. To refresh this SSO "
                "session run aws sso login with the corresponding profile.",
                format="bare",
                exit=255,
            ),
        ],
    )
    def test_an_expired_session_stops_the_run_and_loses_nothing(
        self,
        aws: FakeAws,
        fixture_dir: Path,
        step: dict[str, Any],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        put_cases(fixture_dir, few(*SMALL[:3]))
        aws.plan("ok", step)
        delays: list[float] = []
        with pytest.raises(oracle.SessionExpiredError):
            run_record(fixture_dir, sleep=delays.append, jitter=lambda: 0.5)
        assert backoff(delays) == []
        assert len(aws.requests()) == 2
        assert list(recorded(fixture_dir)) == [SMALL[0]]

        aws.plan()
        aws.forget()
        record(fixture_dir)
        assert len(aws.requests()) == 2
        assert list(recorded(fixture_dir)) == list(SMALL[:3])

    def test_expired_credentials_are_caught_by_the_preflight(
        self, aws: FakeAws, fixture_dir: Path
    ) -> None:
        put_cases(fixture_dir, few(*SMALL))
        aws.plan(preflight=error("ExpiredToken", "expired"))
        with pytest.raises(oracle.SessionExpiredError):
            record(fixture_dir)
        assert aws.operations() == ["sts get-caller-identity"]
        assert not (recorded_file(fixture_dir)).exists()

    def test_a_missing_profile_is_caught_by_the_preflight(
        self, aws: FakeAws, fixture_dir: Path
    ) -> None:
        put_cases(fixture_dir, few(*SMALL))
        said = "The config profile (oracle-test) could not be found"
        aws.plan(preflight=error("x", said, format="bare", exit=253))
        with pytest.raises(oracle.AwsRefusedError):
            record(fixture_dir)
        assert aws.operations() == ["sts get-caller-identity"]

    def test_the_call_cap_counts_every_process(self, aws: FakeAws, fixture_dir: Path) -> None:
        put_cases(fixture_dir, few(*SMALL))
        aws.plan(error("Throttling"), "ok")
        with pytest.raises(oracle.CallCapError):
            record(fixture_dir, max_calls=4)
        # Preflight, a throttled attempt, its retry, and one more case
        assert len(aws.calls()) == 4
        assert list(recorded(fixture_dir)) == list(SMALL[:2])

    def test_the_cap_cannot_be_raised_above_the_hard_limit(self) -> None:
        assert oracle.AwsCli(PROFILE, max_calls=10**6).max_calls == oracle.MAX_AWS_CALLS
        assert oracle.MAX_RETRIES == 4

    @pytest.mark.parametrize("leak", ["account", "key", "caller"])
    def test_the_scrubber_stops_the_run_before_anything_is_written(
        self, aws: FakeAws, fixture_dir: Path, tmp_path: Path, leak: str
    ) -> None:
        put_cases(fixture_dir, few(*SMALL[:3]))
        aws.plan("ok", {"leak": leak}, "ok")
        with pytest.raises(oracle.ScrubError) as stopped:
            record(fixture_dir)
        assert list(recorded(fixture_dir)) == [SMALL[0]]
        assert len(aws.requests()) == 2  # the run did not go on
        written = everything_written(tmp_path, aws.state, tmp_path / "bin")
        for secret in fake_aws.IDENTIFYING:
            assert secret not in written
            assert secret not in str(stopped.value)

    def test_fields_nobody_asked_for_are_dropped(self, aws: FakeAws, fixture_dir: Path) -> None:
        put_cases(fixture_dir, few(SMALL[0]))
        record(fixture_dir)
        text = (recorded_file(fixture_dir)).read_text(encoding="utf-8")
        for dropped in ("ResponseMetadata", "RequestId", "Caller", "StartPosition", "Column"):
            assert dropped not in text

    @pytest.mark.parametrize(
        "step",
        [
            {"shape": "truncated"},
            {"raw": "this is not JSON"},
            {"raw": "[]"},
            {"raw": '{"EvaluationResults": []}'},
            {"raw": json.dumps({"EvaluationResults": [{"EvalActionName": "s3:GetObject"}]})},
            {
                "raw": json.dumps(
                    {
                        "EvaluationResults": [
                            {"EvalActionName": "s3:GetObject", "EvalDecision": "maybe"}
                        ]
                    }
                )
            },
            {
                "raw": json.dumps(
                    {
                        "EvaluationResults": [
                            {"EvalActionName": "iam:PassRole", "EvalDecision": "allowed"}
                        ]
                    }
                )
            },
        ],
    )
    def test_an_answer_in_an_unexpected_shape_stops_the_run(
        self, aws: FakeAws, fixture_dir: Path, step: dict[str, Any]
    ) -> None:
        put_cases(fixture_dir, few(*SMALL[:2]))
        aws.plan("ok", step)
        with pytest.raises(oracle.UnexpectedAnswerError):
            record(fixture_dir)
        assert list(recorded(fixture_dir)) == [SMALL[0]]

    def test_the_older_response_shape_is_understood(self, aws: FakeAws, fixture_dir: Path) -> None:
        case = BY_ID[SMALL[0]]
        put_cases(fixture_dir, [case])
        aws.plan({"shape": "per-resource"})
        record(fixture_dir)
        outcome = recorded(fixture_dir)[case.id]
        assert len(outcome.answers) == len(case.probes())
        for action, resource in case.probes():
            expected = fake_aws.decide(action, resource)
            assert oracle.verdict_for(outcome, action, resource).decision == expected
        assert oracle.unanswered_probes([case], [outcome]) == []

    def test_only_the_resource_star_takes_the_aggregate_for_its_answer(
        self, aws: FakeAws, fixture_dir: Path
    ) -> None:
        star = BY_ID["structure-star-wide-policy"]
        several = BY_ID[SMALL[0]]
        single = dataclasses.replace(several, id="one-resource", resources=several.resources[:1])
        cases = [star, several, single]
        put_cases(fixture_dir, cases)
        aws.plan(*[{"shape": "aggregate-only"}] * 3)
        record(fixture_dir)
        found = recorded(fixture_dir)
        assert oracle.verdict_for(found[star.id], "s3:GetObject", "*").decision == "allowed"
        # An aggregate says nothing about one ARN: AWS may have evaluated another resource
        assert oracle.verdict_for(found[several.id], *several.probes()[0]) is None
        assert oracle.verdict_for(found[single.id], *single.probes()[0]) is None
        missing = oracle.unanswered_probes(cases, list(found.values()))
        assert len(missing) == len(several.probes()) + len(single.probes())
        assert missing[0].startswith(f"{several.id}: no answer for s3:GetObject on arn:aws:s3:::")
        # The recording still covers the cases: what is missing is an answer, not a request
        assert oracle.coverage_problems(cases, list(found.values())) == []

    def test_boundary_and_context_details_are_kept(self, aws: FakeAws, fixture_dir: Path) -> None:
        case = BY_ID[SMALL[0]]
        put_cases(fixture_dir, [case])
        aws.plan({"shape": "boundary"})
        record(fixture_dir)
        answer = recorded(fixture_dir)[case.id].answers[0]
        assert answer.verdict.boundary_allows is False
        first = answer.resources[0]
        assert first.boundary_allows is False
        assert first.missing_context == ("aws:CurrentTime", "aws:SourceIp")
        assert first.details == (("Identity Policy", "allowed"),)
        assert answer.resources[1].boundary_allows is None

    def test_a_denial_by_the_recording_accounts_organization_is_marked(
        self, aws: FakeAws, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cases = few(*SMALL[:2])
        put_cases(fixture_dir, cases)
        aws.plan({"shape": "organization"})
        record(fixture_dir)
        found = recorded(fixture_dir)
        first, second = cases[0].resources[:2]
        denied = oracle.verdict_for(found[SMALL[0]], "s3:GetObject", first)
        assert (denied.decision, denied.organizations_allow) == ("explicitDeny", False)
        assert oracle.verdict_for(found[SMALL[0]], "s3:GetObject", second).organizations_allow
        assert oracle.decided_by_organization(found[SMALL[0]])
        assert not oracle.decided_by_organization(found[SMALL[1]])
        capsys.readouterr()
        assert oracle.check(cases_file(fixture_dir), recorded_file(fixture_dir)) == 0
        assert "1 cases were denied by a service control policy" in capsys.readouterr().out

    def test_details_in_an_unexpected_shape_are_dropped_and_the_decision_is_kept(
        self, aws: FakeAws, fixture_dir: Path
    ) -> None:
        case = BY_ID[SMALL[0]]
        put_cases(fixture_dir, [case])
        aws.plan({"shape": "odd-details"})
        record(fixture_dir)
        outcome = recorded(fixture_dir)[case.id]
        answer = outcome.answers[0]
        assert answer.verdict == oracle.Verdict("s3:GetObject", "implicitDeny")
        assert answer.resources[0] == oracle.Verdict(
            case.resources[0],
            "allowed",
            missing_context=("aws:SourceIp",),
            matched=("PolicyInputList.1",),
            details=(("Boundary", "allowed"),),
        )
        assert oracle.unanswered_probes([case], [outcome]) == []

    def test_progress_is_one_line_per_case(
        self, aws: FakeAws, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        put_cases(fixture_dir, few(*SMALL[:2]))
        aws.plan("ok", error("InvalidInput", "no"))
        record(fixture_dir)
        lines = capsys.readouterr().out.splitlines()
        assert lines[0] == (
            "2 cases, 0 already recorded, 0 recorded answers out of date and dropped, "
            "2 to ask in this run"
        )
        assert lines[2] == f"[   1/2] {SMALL[0]}: 18 probes asked (calls 2/1000, retries 0)"
        assert lines[3] == (
            f"[   2/2] {SMALL[1]}: refused by AWS with error code InvalidInput "
            "(calls 3/1000, retries 0)"
        )
        assert lines[4] == "recorded 2 cases in this run; 0 of 2 are still missing"

    def test_without_an_aws_executable_the_run_says_so(
        self, fixture_dir: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        put_cases(fixture_dir, few(SMALL[0]))
        monkeypatch.setenv("PATH", str(tmp_path / "empty"))
        with pytest.raises(oracle.AwsRefusedError, match="could not be started from PATH"):
            record(fixture_dir)


@needs_a_launcher
class TestCommandLine:
    @pytest.fixture(autouse=True)
    def no_waiting(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(oracle.time, "sleep", lambda seconds: None)

    def run(self, fixture_dir: Path, command: str, *arguments: str) -> int:
        files = ["--cases", str(cases_file(fixture_dir))]
        if command != "generate":
            files += ["--recorded", str(recorded_file(fixture_dir))]
        code: int = oracle.main([command, *files, *arguments])
        return code

    def test_the_profile_is_required_and_the_environment_is_no_fallback(
        self, aws: FakeAws, fixture_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        put_cases(fixture_dir, few(*SMALL))
        monkeypatch.setenv("AWS_PROFILE", PROFILE)
        monkeypatch.setenv("AWS_DEFAULT_PROFILE", PROFILE)
        with pytest.raises(SystemExit) as usage:
            self.run(fixture_dir, "record")
        assert usage.value.code == 2
        with pytest.raises(SystemExit):
            self.run(fixture_dir, "record", "--profile")
        assert aws.calls() == []
        assert not recorded_file(fixture_dir).exists()

    def test_record_then_check(self, aws: FakeAws, fixture_dir: Path) -> None:
        put_cases(fixture_dir, few(*SMALL))
        assert self.run(fixture_dir, "check") == 1
        assert self.run(fixture_dir, "record", "--profile", PROFILE, "--limit", "3") == 0
        assert list(recorded(fixture_dir)) == list(SMALL[:3])
        assert self.run(fixture_dir, "check") == 1
        assert self.run(fixture_dir, "record", "--profile", PROFILE) == 0
        assert list(recorded(fixture_dir)) == list(SMALL)
        assert self.run(fixture_dir, "check") == 0

    def test_both_files_can_be_anywhere(
        self, aws: FakeAws, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The recording run reads the cases of a clean copy and writes somewhere else
        clean_copy = tmp_path / "clean" / "deep" / "the-cases.json"
        clean_copy.parent.mkdir(parents=True)
        oracle.write_cases(clean_copy, few(*SMALL[:2]))
        answers = tmp_path / "out" / "not-there-yet" / "answers.json"
        monkeypatch.chdir(tmp_path)
        arguments = ["--cases", str(clean_copy), "--recorded", str(answers)]
        assert oracle.main(["record", "--profile", PROFILE, *arguments]) == 0
        assert [outcome.case_id for outcome in oracle.load_recorded(answers)[0]] == list(SMALL[:2])
        assert oracle.main(["check", *arguments]) == 0
        assert sorted(path.name for path in clean_copy.parent.iterdir()) == ["the-cases.json"]
        assert sorted(path.name for path in answers.parent.iterdir()) == ["answers.json"]

    def test_the_default_files_are_the_committed_ones(self) -> None:
        args = oracle._parser().parse_args(["record", "--profile", PROFILE])
        assert args.cases == COMMITTED_CASES
        assert args.recorded == COMMITTED_CASES.with_name("recorded.json")
        assert (args.limit, args.max_calls) == (None, oracle.MAX_AWS_CALLS)
        assert oracle._parser().parse_args(["check"]).recorded == args.recorded
        assert oracle._parser().parse_args(["generate"]).cases == COMMITTED_CASES

    def test_record_and_check_need_nothing_but_the_script_itself(
        self, aws: FakeAws, fixture_dir: Path, tmp_path: Path
    ) -> None:
        # A copy of the script alone, without the corpus module beside it, in a
        # process that cannot import anything from this repository
        alone = tmp_path / "alone"
        alone.mkdir()
        shutil.copy(SCRIPT, alone / SCRIPT.name)
        put_cases(fixture_dir, few(*SMALL[:2]))
        files = [
            "--cases",
            str(cases_file(fixture_dir)),
            "--recorded",
            str(recorded_file(fixture_dir)),
        ]
        for arguments in (["record", "--profile", PROFILE, *files], ["check", *files]):
            finished = subprocess.run(
                [sys.executable, "-I", str(alone / SCRIPT.name), *arguments],
                capture_output=True,
                text=True,
                cwd=alone,
                check=False,
            )
            assert finished.returncode == 0, finished.stderr
        assert list(recorded(fixture_dir)) == list(SMALL[:2])
        # generate is the one command that needs the corpus, and says so by failing
        finished = subprocess.run(
            [sys.executable, "-I", str(alone / SCRIPT.name), "generate", *files[:2]],
            capture_output=True,
            text=True,
            cwd=alone,
            check=False,
        )
        assert finished.returncode != 0 and "iam_oracle_corpus" in finished.stderr

    @pytest.mark.parametrize(
        ("plan", "preflight", "code", "says"),
        [
            (["ok", error("ExpiredToken")], "ok", 3, "sign in again and rerun the same command"),
            ([], error("ExpiredToken"), 3, "has expired"),
            (["ok", error("AccessDenied")], "ok", 4, "error code AccessDenied"),
            (["ok", {"shape": "truncated"}], "ok", 4, "cut short"),
            (["ok"] + [error("Throttling")] * 5, "ok", 6, "after 4 retries"),
            (["ok", {"leak": "account"}], "ok", 7, "did not pass the scrubber"),
        ],
    )
    def test_each_way_of_stopping_has_its_exit_code(
        self,
        aws: FakeAws,
        fixture_dir: Path,
        capsys: pytest.CaptureFixture[str],
        plan: list[Any],
        preflight: Any,
        code: int,
        says: str,
    ) -> None:
        put_cases(fixture_dir, few(*SMALL))
        aws.plan(*plan, preflight=preflight)
        assert self.run(fixture_dir, "record", "--profile", PROFILE) == code
        shown = capsys.readouterr()
        assert says in shown.err
        for secret in fake_aws.IDENTIFYING:
            assert secret not in shown.out + shown.err

    def test_the_call_cap_has_its_exit_code(self, aws: FakeAws, fixture_dir: Path) -> None:
        put_cases(fixture_dir, few(*SMALL))
        assert self.run(fixture_dir, "record", "--profile", PROFILE, "--max-calls", "3") == 5
        assert len(aws.calls()) == 3
        assert list(recorded(fixture_dir)) == list(SMALL[:2])

    def test_a_profile_with_shell_characters_never_reaches_a_process(
        self, aws: FakeAws, fixture_dir: Path
    ) -> None:
        put_cases(fixture_dir, few(*SMALL))
        assert self.run(fixture_dir, "record", "--profile", "x; id") == 1
        assert aws.calls() == []

    def test_without_cases_record_says_to_generate_first(
        self, aws: FakeAws, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert self.run(fixture_dir, "record", "--profile", PROFILE) == 1
        assert "run generate first" in capsys.readouterr().err
        assert aws.calls() == []


class TestCheck:
    def full_recording(self, fixture_dir: Path) -> list[Any]:
        outcomes = [stand_in_outcome(case) for case in CORPUS]
        put_cases(fixture_dir, CORPUS)
        oracle.write_recorded(recorded_file(fixture_dir), outcomes, "2026-01-01")
        return outcomes

    def check(self, fixture_dir: Path) -> int:
        code: int = oracle.main(
            [
                "check",
                "--cases",
                str(cases_file(fixture_dir)),
                "--recorded",
                str(recorded_file(fixture_dir)),
            ]
        )
        return code

    def test_a_complete_recording_of_the_whole_corpus_passes(
        self, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self.full_recording(fixture_dir)
        assert self.check(fixture_dir) == 0
        shown = capsys.readouterr().out
        assert f"{len(CORPUS)} evaluated, 0 refused" in shown
        assert "recorded on 2026-01-01" in shown

    def test_a_missing_recording_fails(
        self, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        put_cases(fixture_dir, CORPUS)
        assert self.check(fixture_dir) == 1
        assert "recorded.json does not exist; run record" in capsys.readouterr().err

    def test_probes_without_a_decision_are_counted_and_do_not_fail_the_check(
        self, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        outcomes = self.full_recording(fixture_dir)
        first = outcomes[0]
        answer = first.answers[0]
        trimmed = dataclasses.replace(answer, resources=answer.resources[1:])
        partial = dataclasses.replace(first, answers=(trimmed, *first.answers[1:]))
        oracle.write_recorded(recorded_file(fixture_dir), [partial, *outcomes[1:]], "2026-01-01")
        assert self.check(fixture_dir) == 0
        shown = capsys.readouterr().out
        assert "1 probes of evaluated cases have no decision from AWS" in shown
        assert f"{CORPUS[0].id}: no answer for {CORPUS[0].actions[0]} on " in shown

    def test_a_request_aws_refused_counts_as_recorded(
        self, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        outcomes = self.full_recording(fixture_dir)
        refused = oracle.Outcome(
            CORPUS[0].id, CORPUS[0].digest(), oracle.REJECTED, error_code="InvalidInput"
        )
        oracle.write_recorded(recorded_file(fixture_dir), [refused, *outcomes[1:]], "2026-01-01")
        assert self.check(fixture_dir) == 0
        assert f"{len(CORPUS) - 1} evaluated, 1 refused by AWS" in capsys.readouterr().out

    def test_a_gap_in_the_recording_fails(
        self, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        outcomes = self.full_recording(fixture_dir)
        stale = dataclasses.replace(outcomes[1], digest=oracle.content_digest("other content"))
        extra = dataclasses.replace(outcomes[2], case_id="no-such-case")
        kept = [stale, *outcomes[2:], extra, outcomes[2]]
        oracle.write_recorded(recorded_file(fixture_dir), kept, "2026-01-01")
        assert self.check(fixture_dir) == 1
        said = capsys.readouterr().err
        assert f"{CORPUS[0].id}: not recorded" in said
        assert f"{CORPUS[1].id}: the recorded answer is for different content" in said
        assert "no-such-case: recorded, but no case has this id" in said
        assert f"{CORPUS[2].id}: recorded more than once" in said

    def test_identifying_text_in_the_recording_fails(
        self, fixture_dir: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self.full_recording(fixture_dir)
        path = recorded_file(fixture_dir)
        text = path.read_text(encoding="utf-8")
        path.write_text(
            text.replace("oracle-data/tmp/x", "oracle-data/999999999999", 1), encoding="utf-8"
        )
        assert self.check(fixture_dir) == 7
        said = capsys.readouterr().err
        assert "did not pass the scrubber" in said and "999999999999" not in said


class TestFiles:
    def test_cases_survive_a_round_trip(self) -> None:
        assert oracle.parse_cases(oracle.render_cases(CORPUS)) == CORPUS

    def test_recordings_survive_a_round_trip(self) -> None:
        case = BY_ID[SMALL[0]]
        evaluated = stand_in_outcome(case)
        detailed = oracle.Outcome(
            "detailed",
            oracle.content_digest("x"),
            oracle.EVALUATED,
            answers=(
                oracle.ActionAnswer(
                    verdict=oracle.Verdict(
                        "s3:GetObject",
                        "explicitDeny",
                        missing_context=("aws:SourceIp",),
                        matched=("PolicyInputList.2",),
                        boundary_allows=True,
                        organizations_allow=False,
                        details=(("Identity Policy", "allowed"),),
                    ),
                    template=None,
                    resources=(),
                ),
            ),
        )
        refused = oracle.Outcome(
            "refused", oracle.content_digest("y"), oracle.REJECTED, error_code="InvalidInput"
        )
        text = oracle.render_recorded([evaluated, detailed, refused], "2026-01-01")
        assert oracle.parse_recorded(text) == ([evaluated, detailed, refused], "2026-01-01")
        assert json.loads(text)["results"][2] == {
            "id": "refused",
            "hash": oracle.content_digest("y"),
            "outcome": "rejected",
            "error_code": "InvalidInput",
            "error_message": None,
        }
        # One line per case, so that a diff reads case by case
        assert len(text.splitlines()) == 5 + 3 + 2
        assert json.loads(oracle.render_recorded([], "2026-01-01"))["results"] == []

    @pytest.mark.parametrize(
        ("old", "new"),
        [
            ('"format": 1', '"format": 2'),
            ('"note": ', '"remark": '),
            ('"hash": "', '"hash": "a'),
            ('"actions": [', '"actions": [7, '),
            ('"context": []', '"context": {}'),
        ],
    )
    def test_cases_in_another_format_are_refused(self, old: str, new: str) -> None:
        text = oracle.render_cases(CORPUS[:1])
        assert old in text
        with pytest.raises(oracle.FileFormatError):
            oracle.parse_cases(text.replace(old, new, 1))

    def test_an_invalid_case_in_the_file_is_refused(self) -> None:
        bad = dataclasses.replace(CORPUS[0], actions=("s3:GetObject", "iam:PassRole"))
        with pytest.raises(oracle.CorpusError, match="one service"):
            oracle.parse_cases(oracle.render_cases([bad]))
        with pytest.raises(oracle.CorpusError, match="used twice"):
            oracle.parse_cases(oracle.render_cases([CORPUS[0], CORPUS[0]]))

    @pytest.mark.parametrize(
        ("old", "new"),
        [
            ('"format": 1', '"format": 3'),
            ('"outcome": "evaluated"', '"outcome": "guessed"'),
            ('"decision": "allowed"', '"decision": "permitted"'),
            ('"resources": [', '"extra": 1, "resources": ['),
            ('"recorded_on": "2026-01-01"', '"recorded_on": 20260101'),
        ],
    )
    def test_a_recording_in_another_format_is_refused(self, old: str, new: str) -> None:
        text = oracle.render_recorded([stand_in_outcome(BY_ID[SMALL[0]])], "2026-01-01")
        assert old in text
        with pytest.raises(oracle.FileFormatError):
            oracle.parse_recorded(text.replace(old, new, 1))

    def test_files_are_replaced_in_one_step(self, fixture_dir: Path) -> None:
        put_cases(fixture_dir, CORPUS[:2])
        put_cases(fixture_dir, CORPUS[:3])
        assert [path.name for path in fixture_dir.iterdir()] == ["cases.json"]
        assert len(oracle.load_cases(fixture_dir / "cases.json")) == 3


class TestFailureClassification:
    @pytest.mark.parametrize(
        ("stderr", "kind", "code"),
        [
            (
                "\nAn error occurred (Throttling) when calling the SimulateCustomPolicy operation "
                "(reached max retries: 0): Rate exceeded\n",
                "throttled",
                "Throttling",
            ),
            (
                '{\n    "Code": "ServiceFailure",\n    "Message": "try later"\n}\n',
                "server",
                "ServiceFailure",
            ),
            (
                "aws: [ERROR]: An error occurred (InvalidInput) when calling the "
                "SimulateCustomPolicy operation: Syntax errors in policy.\n\n"
                "Additional error details:\nType: Sender\n",
                "invalid",
                "InvalidInput",
            ),
            ("An error occurred (PolicyEvaluation): could not", "unevaluable", "PolicyEvaluation"),
            (
                "An error occurred (ExpiredToken) when calling the X operation: old",
                "expired",
                "ExpiredToken",
            ),
            (
                "An error occurred (AccessDenied) when calling the X operation: no",
                "refused",
                "AccessDenied",
            ),
            (
                "An error occurred (LimitExceeded) when calling the X operation: no",
                "unknown",
                "LimitExceeded",
            ),
            (
                "Error when retrieving token from sso: Token has expired and refresh failed",
                "expired",
                None,
            ),
            (
                "Unable to locate credentials. You can configure credentials by running",
                "refused",
                None,
            ),
            ('Could not connect to the endpoint URL: "https://iam.amazonaws.com/"', "server", None),
            ("Read timeout on endpoint URL", "server", None),
            (
                'Warning: something about the configuration\n{"Code": "Throttling", '
                '"Message": "Rate exceeded"}\n',
                "throttled",
                "Throttling",
            ),
            (
                '{"Code": "ParamValidation", "Message": "Parameter validation failed:\\n'
                'Invalid length for parameter ActionNames[0], value: 2, valid min length: 3"}',
                "invalid",
                "ParamValidation",
            ),
            (
                "\nParameter validation failed:\nInvalid length for parameter ActionNames[0]",
                "invalid",
                "ParamValidation",
            ),
            ("", "unknown", None),
            ("{not json", "unknown", None),
            ("} not json {", "unknown", None),
            ('{"Code": 7}', "unknown", None),
        ],
    )
    def test_cli_errors_are_sorted_by_what_to_do(
        self, stderr: str, kind: str, code: str | None
    ) -> None:
        failure = oracle.classify_failure(stderr)
        assert (failure.kind, failure.code) == (kind, code)

    def test_the_enhanced_format_message_stops_before_the_details(self) -> None:
        failure = oracle.classify_failure(
            "aws: [ERROR]: An error occurred (InvalidInput) when calling the SimulateCustomPolicy "
            "operation: Syntax errors in policy.\n\nAdditional error details:\nType: Sender\n"
        )
        assert failure.message == "Syntax errors in policy."

    @pytest.mark.parametrize(
        ("code", "shown"),
        [
            ("Throttling", "error code Throttling"),
            (None, "an error without a recognizable code"),
            ("has spaces", "an error without a recognizable code"),
            ("X999999999999", "an error whose code was withheld"),
        ],
    )
    def test_only_a_plain_error_code_is_ever_shown(self, code: str | None, shown: str) -> None:
        failure = oracle.Failure("unknown", code, f"secret text about {fake_aws.FOREIGN_ARN}")
        assert failure.shown() == shown

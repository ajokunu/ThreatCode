"""The AWS layer of the collector: the guard, credentials, disk, paging, outcomes, CLI.

No test here makes an AWS call or reads a real profile:

- every test runs with ``HOME`` (``USERPROFILE`` on Windows) set to a temporary
  directory that holds fake
  ``~/.aws/config`` and ``~/.aws/credentials`` files, and with every ``AWS_*``
  variable removed;
- every socket connection and name lookup raises (``no_network``), which also
  catches the instance and container metadata providers and STS or SSO traffic of
  credential resolution;
- every client the collector makes has its transport replaced by one that records
  and raises, and its answers come from botocore's Stubber, which checks each
  expected call and validates each answer against the service model.

The answers of a whole account are hand-written in the lab recorder's file format
(``tests/fixtures/agentcore_collector/account.json``: service and operation as the
AWS CLI spells them, CLI arguments, the response). The format is extended by
``error_code`` for an answer the recorder cannot record: an error.
"""

from __future__ import annotations

import ast
import datetime
import importlib
import json
import logging
import os
import socket
import stat
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

import pytest
from click.testing import CliRunner

from tests.test_collector.botocore_support import require_botocore
from threatcode.agentcore.collector import aws
from threatcode.agentcore.collector.allowlist import (
    ALLOWLIST,
    AllowlistError,
    OperationSpec,
    Scope,
    shipped_policy_text,
    spec_for,
)
from threatcode.agentcore.collector.convert import convert
from threatcode.agentcore.collector.snapshot import load_snapshot
from threatcode.cli import cli

ROOT = Path(__file__).resolve().parents[2]
RECORDING = ROOT / "tests" / "fixtures" / "agentcore_collector" / "account.json"
ACCOUNT = "111122223333"
REGION = "us-west-2"
PROFILE = "collector"
NOW = datetime.datetime(2026, 11, 24, 12, 0, 0, tzinfo=datetime.timezone.utc)
CANARY = "CANARY"
CLI_SERVICES = {"s3api": "s3"}
FAKE_KEY = "AKIAFAKEFAKEFAKEFAKE"
FAKE_SECRET = "fake-secret-key-not-real-0000000000000000"
SNAPSHOT = ["agentcore", "snapshot", "--profile", PROFILE, "--region", REGION]
SCOPE = Scope(partition="aws", region=REGION, account=ACCOUNT)


# ---------------------------------------------------------------------------
# No network, no real profile
# ---------------------------------------------------------------------------


class NetworkUsedError(AssertionError):
    pass


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """Every connection or name lookup raises and is recorded; none may be tried.

    The record catches an attempt that botocore's own error handling swallows, such
    as a metadata lookup whose failure falls back to a default.
    """
    attempts: list[str] = []

    def refuse(*arguments: object, **__: object) -> None:
        attempts.append(repr(arguments[:2]))
        raise NetworkUsedError("a test opened a network connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    yield attempts
    assert attempts == [], "a connection was tried"


@pytest.fixture(autouse=True)
def quiet_loggers_reset() -> Iterator[None]:
    """Each test starts with botocore's loggers as a user's process has them."""
    names = ("botocore", "boto3", "urllib3", "s3transfer")
    before = {name: logging.getLogger(name).level for name in names}
    for name in names:
        logging.getLogger(name).setLevel(logging.NOTSET)
    yield
    for name, level in before.items():
        logging.getLogger(name).setLevel(level)


CONFIG = f"""\
[default]
region = {REGION}

[profile {PROFILE}]
region = {REGION}

[profile empty]
region = {REGION}

[profile sourced]
role_arn = arn:aws:iam::{ACCOUNT}:role/collector
credential_source = Environment

[profile chained]
role_arn = arn:aws:iam::{ACCOUNT}:role/collector
source_profile = imds

[profile imds]
role_arn = arn:aws:iam::{ACCOUNT}:role/base
credential_source = Ec2InstanceMetadata

[profile loop-a]
role_arn = arn:aws:iam::{ACCOUNT}:role/a
source_profile = loop-b

[profile loop-b]
role_arn = arn:aws:iam::{ACCOUNT}:role/b
source_profile = loop-a
"""

CREDENTIALS = f"""\
[default]
aws_access_key_id = {FAKE_KEY}
aws_secret_access_key = {FAKE_SECRET}

[{PROFILE}]
aws_access_key_id = {FAKE_KEY}
aws_secret_access_key = {FAKE_SECRET}
"""


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in list(os.environ):
        upper = name.upper()
        if upper.startswith("AWS_") or upper in ("BOTO_CONFIG", "REQUESTS_CA_BUNDLE"):
            monkeypatch.delenv(name)
        elif upper.endswith("_PROXY"):
            monkeypatch.delenv(name)
    # Neither the developer's shell nor the system's settings decide what a test says
    monkeypatch.setattr(aws.urllib.request, "getproxies", lambda: {})
    home = tmp_path / "home"
    (home / ".aws").mkdir(parents=True)
    (home / ".aws" / "config").write_text(CONFIG, encoding="utf-8")
    (home / ".aws" / "credentials").write_text(CREDENTIALS, encoding="utf-8")
    # Path.home() reads USERPROFILE on Windows and HOME elsewhere
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


# Where the operating system lacks a call that ``write_snapshot`` takes (Windows), the
# snapshot command refuses before it reads anything (``test_a_platform_without_...``), so
# the checks of the file and its directory have nothing to run on there.
writes_private_files = pytest.mark.skipif(
    bool(aws.missing_for_private_files()),
    reason="this operating system lacks "
    + ", ".join(aws.missing_for_private_files())
    + ", so a snapshot is refused before any file is checked or written",
)


@pytest.fixture
def out_dir(tmp_path: Path) -> Path:
    path = tmp_path / "out"
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)
    return path


@pytest.fixture
def boto() -> aws._Botocore:
    require_botocore()
    return aws.require_extra()


def settings(out: Path, *, profile: str = PROFILE, name: str = "snap.json") -> aws.Settings:
    return aws.Settings(
        profile=profile,
        region=REGION,
        partition="aws",
        output=out / name,
        create_directory=False,
        keep_account_ids=False,
    )


# ---------------------------------------------------------------------------
# A transport that must never be used, and Stubber from the recording
# ---------------------------------------------------------------------------


@dataclass
class Transport:
    """An HTTP session that records every request it is asked to send, and raises."""

    sent: list[str] = field(default_factory=list)
    answer: Callable[[Any], Any] | None = None

    def send(self, request: Any) -> Any:
        self.sent.append(str(request.url))
        if self.answer is not None:
            return self.answer(request)
        raise NetworkUsedError("the transport was used")

    def close(self) -> None:
        pass


def operation_of(service_model: Any, kebab: str) -> str:
    botocore = require_botocore()
    for name in service_model.operation_names:
        if botocore.xform_name(name, "-") == kebab:
            return str(name)
    raise AssertionError(f"no operation {kebab}")


def api_parameters(operation_model: Any, arguments: list[str]) -> dict[str, Any]:
    """CLI arguments (``--name value [value...]``) as the API parameters they stand for."""
    botocore = require_botocore()
    members = operation_model.input_shape.members if operation_model.input_shape else {}
    by_flag = {f"--{botocore.xform_name(name, '-')}": name for name in members}
    parameters: dict[str, Any] = {}
    index = 0
    while index < len(arguments):
        name = by_flag[arguments[index]]
        values: list[str] = []
        index += 1
        while index < len(arguments) and not arguments[index].startswith("--"):
            values.append(arguments[index])
            index += 1
        shape = members[name]
        if shape.type_name == "list":
            parameters[name] = values
        elif shape.type_name == "integer":
            parameters[name] = int(values[0])
        else:
            parameters[name] = values[0]
    return parameters


@dataclass
class Stubs:
    """Every client the collector makes, stubbed from recordings, transport refused."""

    queues: dict[str, list[dict[str, Any]]]
    transports: dict[str, Transport] = field(default_factory=dict)
    stubbers: dict[str, Any] = field(default_factory=dict)
    clients: dict[str, Any] = field(default_factory=dict)
    on_client: Callable[[str, Any], None] | None = None

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        original = aws._new_client
        require_botocore()
        stub = importlib.import_module("botocore.stub")

        def stubbed(session: Any, service: str, region: str, boto: Any, scope_of: Any) -> Any:
            client = original(session, service, region, boto, scope_of)
            transport = Transport()
            client._endpoint.http_session = transport
            stubber = stub.Stubber(client)
            model = client.meta.service_model
            key = service if region == REGION else f"{service}@{region}"
            for entry in self.queues.pop(key, []):
                operation = operation_of(model, entry["operation"])
                method = require_botocore().xform_name(operation)
                expected = api_parameters(model.operation_model(operation), entry["arguments"])
                if "error_code" in entry:
                    stubber.add_client_error(
                        method,
                        service_error_code=entry["error_code"],
                        service_message=entry.get("error_message", ""),
                        expected_params=expected,
                    )
                else:
                    stubber.add_response(method, entry["response"], expected)
            stubber.activate()
            self.transports[key] = transport
            self.stubbers[key] = stubber
            self.clients[key] = client
            if self.on_client is not None:
                self.on_client(service, client)
            return client

        monkeypatch.setattr(aws, "_new_client", stubbed)

    def assert_done(self) -> None:
        assert not self.queues, f"never called: {sorted(self.queues)}"
        for stubber in self.stubbers.values():
            stubber.assert_no_pending_responses()
        assert all(not transport.sent for transport in self.transports.values())


STUB_ERRORS = ("UnStubbedResponseError", "StubResponseError", "StubAssertionError")


def assert_no_stub_error(path: Path) -> None:
    """Stubber's own errors are botocore errors, which the collector records as failures:
    a call off the recording, or with other parameters, must fail the test instead."""
    for _, operation, _, result in calls_of(path):
        assert result.get("code") not in STUB_ERRORS, operation


def recording() -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = json.loads(RECORDING.read_text(encoding="utf-8"))
    for entry in entries:
        assert entry["format"] == 1 and entry["recorded_utc"]
    return entries


def queues(entries: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    found: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        service = CLI_SERVICES.get(entry["service"], entry["service"])
        # "region" extends the recorder's format: a call made in another Region
        key = f"{service}@{entry['region']}" if "region" in entry else service
        found.setdefault(key, []).append(entry)
    return found


def edit(
    entries: list[dict[str, Any]], operation: str, change: Callable[[dict[str, Any]], None]
) -> list[dict[str, Any]]:
    matched = [entry for entry in entries if entry["operation"] == operation]
    assert matched, operation
    for entry in matched:
        change(entry)
    return entries


def run(
    monkeypatch: pytest.MonkeyPatch,
    out: Path,
    entries: list[dict[str, Any]] | None = None,
    *,
    keep_account_ids: bool = False,
    on_client: Callable[[str, Any], None] | None = None,
) -> tuple[aws.Result, Stubs, list[str]]:
    stubs = Stubs(queues(recording() if entries is None else entries), on_client=on_client)
    stubs.install(monkeypatch)
    said: list[str] = []
    result = aws.take_snapshot(
        profile=PROFILE,
        region=REGION,
        output=out / "snap.json",
        allow_inside_git=False,
        keep_account_ids=keep_account_ids,
        say=said.append,
        now=NOW,
    )
    assert_no_stub_error(result.path)
    return result, stubs, said


def calls_of(path: Path) -> list[tuple[str, str, dict[str, Any], dict[str, Any]]]:
    snapshot = json.loads(path.read_bytes())
    return [
        (call["service"], call["operation"], call["parameters"], call["result"])
        for call in snapshot["calls"]
    ]


def by_operation(path: Path, operation: str) -> list[dict[str, Any]]:
    return [result for _, op, _, result in calls_of(path) if op == operation]


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------


@pytest.fixture
def guarded(home: Path, out_dir: Path, boto: aws._Botocore) -> Callable[..., tuple[Any, Transport]]:
    session = aws.open_session(settings(out_dir), boto)

    def make(service: str, region: str = REGION) -> tuple[Any, Transport]:
        client = aws._new_client(session, service, region, boto, lambda: SCOPE)
        transport = Transport()
        client._endpoint.http_session = transport
        return client, transport

    return make


# Parameters of every allowlisted call, for the requests the guard must let through
EXTRA_PARAMETERS: dict[tuple[str, str], dict[str, Any]] = {
    ("bedrock-agentcore-control", "GetHarness"): {"harnessId": "harness_one-AbCdEf1234"},
    ("bedrock-agentcore-control", "GetCodeInterpreter"): {
        "codeInterpreterId": "interp_one-AbCdEf1234"
    },
    ("bedrock-agentcore-control", "GetBrowser"): {"browserId": "browser_one-AbCdEf1234"},
    ("bedrock-agentcore-control", "GetPolicyEngine"): {"policyEngineId": "engine_one-abcdef1234"},
    ("bedrock-agentcore-control", "ListPolicies"): {"policyEngineId": "engine_one-abcdef1234"},
}


def every_allowed_call() -> list[tuple[str, str, dict[str, Any]]]:
    botocore = require_botocore()
    from tests.test_collector.botocore_support import service_model

    found: dict[tuple[str, str], dict[str, Any]] = dict(EXTRA_PARAMETERS)
    for entry in recording():
        service = CLI_SERVICES.get(entry["service"], entry["service"])
        model = service_model(service)
        operation = operation_of(model, entry["operation"])
        found.setdefault(
            (service, operation),
            api_parameters(model.operation_model(operation), entry["arguments"]),
        )
    assert botocore
    return [(service, operation, found[(service, operation)]) for service, operation in found]


class TestGuard:
    @pytest.mark.parametrize("region", [REGION, "us-east-1"])
    def test_every_allowed_call_goes_to_its_client_s_own_host(
        self, guarded: Callable[..., tuple[Any, Transport]], region: str
    ) -> None:
        """Real requests, not Stubber: the guard's host check sees what a live run sends."""
        botocore = require_botocore()
        calls = every_allowed_call()
        assert {(service, operation) for service, operation, _ in calls} == set(ALLOWLIST)
        for service, operation, parameters in calls:
            client, transport = guarded(service, region)
            with pytest.raises(NetworkUsedError):
                getattr(client, botocore.xform_name(operation))(**parameters)
            host = urlsplit(client.meta.endpoint_url).hostname
            assert transport.sent, operation
            assert {urlsplit(url).hostname for url in transport.sent} == {host}, operation

    def test_an_operation_off_the_allowlist_raises_before_anything_is_sent(
        self, guarded: Callable[[str], tuple[Any, Transport]]
    ) -> None:
        iam, transport = guarded("iam")
        with pytest.raises(AllowlistError, match="not on the collector's allowlist"):
            iam.list_users()
        secrets, secrets_transport = guarded("secretsmanager")
        with pytest.raises(AllowlistError):
            secrets.get_secret_value(SecretId="arn:aws:secretsmanager:us-west-2:1:secret:x")
        control, control_transport = guarded("bedrock-agentcore-control")
        with pytest.raises(AllowlistError):
            control.delete_agent_runtime(agentRuntimeId="agent_one-AbCdEf1234")
        assert transport.sent == secrets_transport.sent == control_transport.sent == []

    @pytest.mark.parametrize(
        ("service", "method", "parameters"),
        [
            ("iam", "get_account_authorization_details", {"Filter": ["User"]}),
            ("iam", "get_account_authorization_details", {"Filter": ["Role"]}),
            ("iam", "get_account_authorization_details", {}),
            (
                "iam",
                "get_account_authorization_details",
                {"Filter": ["Role", "LocalManagedPolicy", "User"]},
            ),
            ("iam", "get_policy", {"PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/customer"}),
            (
                "iam",
                "get_policy_version",
                {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess", "VersionId": "latest"},
            ),
            (
                "bedrock-agentcore-control",
                "get_agent_runtime",
                {"agentRuntimeId": "agent_one-AbCdEf1234", "qualifier": "x"},
            ),
            ("bedrock-agentcore-control", "list_code_interpreters", {"type": "SYSTEM"}),
            ("bedrock-agentcore-control", "list_code_interpreters", {}),
            ("s3", "get_bucket_policy", {"Bucket": "b", "ExpectedBucketOwner": ACCOUNT}),
            ("lambda", "get_function_configuration", {"FunctionName": "short-name"}),
            # Without the page size S3 answers no bucket's Region; the Region filter and
            # the prefix would leave buckets out
            ("s3", "list_buckets", {}),
            ("s3", "list_buckets", {"MaxBuckets": 1000, "BucketRegion": REGION}),
            ("s3", "list_buckets", {"MaxBuckets": 1000, "Prefix": "agent-"}),
            ("s3", "list_buckets", {"MaxBuckets": 1001}),
        ],
    )
    def test_a_parameter_off_the_spec_raises_before_anything_is_sent(
        self,
        guarded: Callable[[str], tuple[Any, Transport]],
        service: str,
        method: str,
        parameters: dict[str, Any],
    ) -> None:
        client, transport = guarded(service)
        with pytest.raises(AllowlistError) as raised:
            getattr(client, method)(**parameters)
        assert transport.sent == []
        for value in parameters.values():
            assert str(value) not in str(raised.value) or str(value) in ("Role", "User")

    def test_an_allowed_call_reaches_the_transport_of_its_aws_host(
        self, guarded: Callable[[str], tuple[Any, Transport]]
    ) -> None:
        iam, transport = guarded("iam")
        with pytest.raises(NetworkUsedError):
            iam.get_account_authorization_details(Filter=["Role", "LocalManagedPolicy"])
        assert transport.sent == ["https://iam.amazonaws.com/"]

    @pytest.mark.parametrize(
        "url",
        [
            "https://evil.example.com/",
            "http://iam.amazonaws.com/",
            "https://iam.amazonaws.com:8443/",
            "https://user:pw@iam.amazonaws.com/",
            "https://user@iam.amazonaws.com/",
            "https://iam.amazonaws.com.evil.example/",
            "https://sts.amazonaws.com/",
        ],
    )
    def test_a_request_to_another_host_raises_before_it_is_sent_and_is_not_retried(
        self, guarded: Callable[[str], tuple[Any, Transport]], url: str
    ) -> None:
        iam, transport = guarded("iam")
        attempts: list[str] = []

        def redirect(request: Any, **_: object) -> None:
            attempts.append(request.url)
            request.url = url

        # Registered last: it runs after signing, as a hostile handler or a resolver
        # bug would, and the guard at before-send still sees the final URL
        iam.meta.events.register("before-sign", redirect)
        with pytest.raises(AllowlistError, match="host other than its AWS endpoint"):
            iam.get_account_authorization_details(Filter=["Role", "LocalManagedPolicy"])
        assert transport.sent == []
        assert len(attempts) == 1

    def test_the_guard_runs_before_the_stubber(
        self, home: Path, out_dir: Path, boto: aws._Botocore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stubs = Stubs({"iam": []})
        stubs.install(monkeypatch)
        session = aws.open_session(settings(out_dir), boto)
        iam = aws._new_client(session, "iam", REGION, boto, lambda: SCOPE)
        with pytest.raises(AllowlistError):
            iam.list_roles()

    def test_no_client_is_made_for_a_service_off_the_list(
        self, home: Path, out_dir: Path, boto: aws._Botocore
    ) -> None:
        session = aws.open_session(settings(out_dir), boto)
        with pytest.raises(AllowlistError):
            aws._new_client(session, "ec2", REGION, boto, lambda: SCOPE)

    @staticmethod
    def fake_client(service: str, endpoint: str) -> Any:
        class Model:
            service_name = service

        class Meta:
            endpoint_url = endpoint
            service_model = Model()

        class Client:
            meta = Meta()

        return Client()

    def test_a_client_whose_endpoint_is_not_aws_is_refused(self) -> None:
        client = self.fake_client("iam", "https://localhost:4566")
        with pytest.raises(AllowlistError, match="did not resolve an AWS endpoint"):
            aws._guard(client, "iam", lambda: SCOPE)

    def test_a_client_of_another_service_than_asked_for_is_refused(self) -> None:
        # The guard of a client sees that client's calls only, so the service is
        # checked once, when the client is made
        client = self.fake_client("secretsmanager", "https://iam.amazonaws.com")
        with pytest.raises(AllowlistError, match="of another service"):
            aws._guard(client, "iam", lambda: SCOPE)

    def test_each_client_s_guard_sees_its_own_calls_only(
        self, guarded: Callable[..., tuple[Any, Transport]]
    ) -> None:
        iam, _ = guarded("iam")
        sts, _ = guarded("sts")
        assert iam.meta.events is not sts.meta.events
        seen: list[str] = []
        iam.meta.events.register("provide-client-params", lambda **kw: seen.append("iam"))
        with pytest.raises(NetworkUsedError):
            sts.get_caller_identity()
        assert seen == []

    @pytest.mark.parametrize(
        ("service", "method", "parameters", "refused"),
        [
            (
                "lambda",
                "get_function_configuration",
                {"FunctionName": "arn:aws:lambda:us-west-2:999988887777:function:tool"},
                "another account",
            ),
            (
                "lambda",
                "get_function_configuration",
                {"FunctionName": f"arn:aws:lambda:eu-west-1:{ACCOUNT}:function:tool"},
                "another region",
            ),
            (
                "lambda",
                "get_function_configuration",
                {"FunctionName": f"arn:aws-cn:lambda:cn-north-1:{ACCOUNT}:function:tool"},
                "another partition",
            ),
            (
                "secretsmanager",
                "get_resource_policy",
                {"SecretId": "arn:aws:secretsmanager:us-west-2:999988887777:secret:s-AbCdEf"},
                "another account",
            ),
            (
                "bedrock-agentcore-control",
                "get_resource_policy",
                {"resourceArn": f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:gateway/g-1"},
                "another region",
            ),
            (
                "dynamodb",
                "get_resource_policy",
                {"ResourceArn": "arn:aws:dynamodb:us-west-2:999988887777:table/orders"},
                "another account",
            ),
            (
                "iam",
                "get_policy",
                {"PolicyArn": "arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess"},
                "another partition",
            ),
        ],
    )
    def test_an_arn_outside_the_run_s_scope_raises_before_anything_is_sent(
        self,
        guarded: Callable[..., tuple[Any, Transport]],
        service: str,
        method: str,
        parameters: dict[str, Any],
        refused: str,
    ) -> None:
        client, transport = guarded(service)
        with pytest.raises(AllowlistError, match=f"names {refused} than the run's") as raised:
            getattr(client, method)(**parameters)
        assert transport.sent == []
        assert "999988887777" not in str(raised.value)

    def test_no_arn_is_sent_before_the_caller_is_known(
        self, home: Path, out_dir: Path, boto: aws._Botocore
    ) -> None:
        session = aws.open_session(settings(out_dir), boto)
        client = aws._new_client(session, "lambda", REGION, boto, lambda: None)
        client._endpoint.http_session = transport = Transport()
        with pytest.raises(AllowlistError, match="before the caller's account is known"):
            client.get_function_configuration(
                FunctionName=f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:tool"
            )
        assert transport.sent == []

    def test_configured_endpoint_urls_are_ignored(
        self, home: Path, out_dir: Path, boto: aws._Botocore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AWS_ENDPOINT_URL", "https://evil.example.com")
        monkeypatch.setenv("AWS_ENDPOINT_URL_IAM", "https://evil.example.com")
        with (home / ".aws" / "config").open("a", encoding="utf-8") as config:
            config.write("endpoint_url = https://evil.example.com\n")
        session = aws.open_session(settings(out_dir), boto)
        client = aws._new_client(session, "iam", REGION, boto, lambda: SCOPE)
        assert client.meta.endpoint_url == "https://iam.amazonaws.com"


class TestOnlyThisModuleTalksToAws:
    def modules(self) -> Iterator[tuple[Path, ast.Module]]:
        for path in sorted((ROOT / "src" / "threatcode").rglob("*.py")):
            yield path, ast.parse(path.read_text(encoding="utf-8"), str(path))

    def test_only_the_aws_module_imports_boto3_or_botocore(self) -> None:
        found: set[str] = set()
        for path, tree in self.modules():
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    names = [node.value] if node.value.startswith(("boto3", "botocore")) else []
                for name in names:
                    if name.split(".")[0] in ("boto3", "botocore"):
                        found.add(path.relative_to(ROOT).as_posix())
        assert found == {"src/threatcode/agentcore/collector/aws.py"}

    def test_the_aws_module_imports_botocore_lazily_and_makes_clients_once(self) -> None:
        path = ROOT / "src" / "threatcode" / "agentcore" / "collector" / "aws.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                module = node.module if isinstance(node, ast.ImportFrom) else node.names[0].name
                assert not (module or "").startswith(("boto", "botocore"))
        constructors = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("create_client", "client", "resource")
        ]
        assert len(constructors) == 1
        (call,) = constructors
        enclosing = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and call in list(ast.walk(node))
        ]
        assert [node.name for node in enclosing] == ["_new_client"]

    def test_importing_the_aws_module_imports_no_botocore(self) -> None:
        code = (
            "import sys; import threatcode.cli; import threatcode.agentcore.collector.aws; "
            "print(sorted(m for m in sys.modules if m.split('.')[0] in ('boto3', 'botocore')))"
        )
        done = subprocess.run(
            [*CHILD_PYTHON, "-c", code],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
            cwd=ROOT,
            env={**clean_environment(), "PYTHONPATH": str(ROOT / "src")},
        )
        assert done.stdout.strip() == "[]"


# ---------------------------------------------------------------------------
# Credentials
# ---------------------------------------------------------------------------


class TestCredentials:
    @pytest.mark.parametrize("profile", [None, "", "default", "Default", "DEFAULT", "-x", "a b"])
    def test_a_missing_default_or_odd_profile_is_refused(self, profile: object) -> None:
        with pytest.raises(aws.RefusedError):
            aws.check_profile(profile)

    def test_the_named_profile_s_own_keys_are_used(
        self, home: Path, out_dir: Path, boto: aws._Botocore
    ) -> None:
        session = aws.open_session(settings(out_dir), boto)
        credentials = session.get_credentials()
        assert credentials is not None
        assert credentials.method == "shared-credentials-file"

    def test_only_providers_of_a_profile_are_left(
        self, home: Path, out_dir: Path, boto: aws._Botocore
    ) -> None:
        session: Any = aws.open_session(settings(out_dir), boto)
        resolver = session.get_component("credential_provider")
        methods = {provider.METHOD for provider in resolver.providers}
        assert methods <= aws.PROFILE_METHODS
        assert not methods & {"env", "container-role", "iam-role", "boto-config"}
        assert "ec2-credentials-file" not in methods

    @pytest.mark.parametrize(
        "variables",
        [
            {"AWS_ACCESS_KEY_ID": FAKE_KEY, "AWS_SECRET_ACCESS_KEY": FAKE_SECRET},
            {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/creds"},
            {"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/x"},
            {"AWS_WEB_IDENTITY_TOKEN_FILE": "/tmp/token", "AWS_ROLE_ARN": "arn:aws:iam::1:role/x"},
            {},
        ],
    )
    def test_credentials_of_the_environment_container_or_instance_are_never_used(
        self,
        home: Path,
        out_dir: Path,
        boto: aws._Botocore,
        monkeypatch: pytest.MonkeyPatch,
        variables: dict[str, str],
    ) -> None:
        for name, value in variables.items():
            monkeypatch.setenv(name, value)
        # Older tools' files, which the providers left out would read
        boto_config = home / "boto.cfg"
        boto_config.write_text(
            f"[Credentials]\naws_access_key_id = {FAKE_KEY}\n"
            f"aws_secret_access_key = {FAKE_SECRET}\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("BOTO_CONFIG", str(boto_config))
        monkeypatch.setenv("AWS_CREDENTIAL_FILE", str(boto_config))
        # "empty" holds no keys: only a provider outside a profile could find any, and
        # the instance provider would open a socket, which no_network refuses
        with pytest.raises(aws.RefusedError, match="holds no credentials"):
            aws.open_session(settings(out_dir, profile="empty"), boto)

    @pytest.mark.parametrize("profile", ["sourced", "chained"])
    def test_a_credential_source_anywhere_in_the_chain_is_refused(
        self, home: Path, out_dir: Path, boto: aws._Botocore, profile: str
    ) -> None:
        with pytest.raises(aws.RefusedError, match="credential_source"):
            aws.open_session(settings(out_dir, profile=profile), boto)

    def test_a_cycle_of_source_profiles_is_refused(
        self, home: Path, out_dir: Path, boto: aws._Botocore
    ) -> None:
        with pytest.raises(aws.RefusedError, match="cycle"):
            aws.open_session(settings(out_dir, profile="loop-a"), boto)

    def test_a_profile_that_is_not_configured_is_refused(
        self, home: Path, out_dir: Path, boto: aws._Botocore
    ) -> None:
        with pytest.raises(aws.RefusedError, match="not in ~/.aws/config"):
            aws.open_session(settings(out_dir, profile="nowhere"), boto)

    def test_botocore_s_own_credential_clients_ignore_configured_endpoints(
        self, home: Path, out_dir: Path, boto: aws._Botocore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # AssumeRole and SSO run on clients botocore makes without the collector's
        # config; the session's own setting keeps them on AWS's endpoints
        monkeypatch.setenv("AWS_ENDPOINT_URL", "https://evil.example.com")
        monkeypatch.setenv("AWS_ENDPOINT_URL_STS", "https://evil.example.com")
        session: Any = aws.open_session(settings(out_dir), boto)
        sts = session.create_client("sts", region_name=REGION)
        assert sts.meta.endpoint_url == f"https://sts.{REGION}.amazonaws.com"

    def test_a_profile_of_the_credentials_file_alone_is_found(
        self, home: Path, out_dir: Path, boto: aws._Botocore
    ) -> None:
        (home / ".aws" / "config").write_text("", encoding="utf-8")
        session = aws.open_session(settings(out_dir), boto)
        assert session.get_credentials() is not None

    def test_a_profile_s_auto_defaults_mode_asks_no_metadata_service(
        self,
        home: Path,
        out_dir: Path,
        boto: aws._Botocore,
        no_network: list[str],
    ) -> None:
        with (home / ".aws" / "config").open("a", encoding="utf-8") as config:
            config.write(f"\n[profile auto]\nregion = {REGION}\ndefaults_mode = auto\n")
        with (home / ".aws" / "credentials").open("a", encoding="utf-8") as credentials:
            credentials.write(
                f"\n[auto]\naws_access_key_id = {FAKE_KEY}\naws_secret_access_key = {FAKE_SECRET}\n"
            )
        session = aws.open_session(settings(out_dir, profile="auto"), boto)
        for service in ("sts", "iam", "s3", "bedrock-agentcore-control"):
            aws._new_client(session, service, REGION, boto, lambda: SCOPE)
        # As botocore makes its own clients for AssumeRole and SSO
        cast(Any, session).create_client("sts", region_name=REGION)
        assert no_network == []

    def test_models_are_read_from_botocore_only(
        self, home: Path, out_dir: Path, boto: aws._Botocore
    ) -> None:
        session: Any = aws.open_session(settings(out_dir), boto)
        assert session.get_component("data_loader").search_paths == [boto.data_path]

    def test_the_files_are_pinned_to_the_home_directory(
        self, home: Path, out_dir: Path, boto: aws._Botocore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        elsewhere = home / "elsewhere"
        elsewhere.write_text("[profile other]\nregion = us-east-1\n", encoding="utf-8")
        monkeypatch.setenv("AWS_CONFIG_FILE", str(elsewhere))
        monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(elsewhere))
        monkeypatch.setenv("AWS_PROFILE", "other")
        session: Any = aws.open_session(settings(out_dir), boto)
        assert session.get_config_variable("config_file") == str(home / ".aws" / "config")
        assert session.get_config_variable("profile") == PROFILE
        assert session.get_credentials().method == "shared-credentials-file"

    @staticmethod
    def helper(directory: Path, script: str) -> Path:
        path = directory / "credential-helper"
        path.write_text(f"#!{sys.executable}\n{script}\n", encoding="utf-8")
        path.chmod(0o700)
        return path

    @pytest.mark.parametrize(
        "script",
        [
            # Fails and prints a token to its error output
            f"import sys; sys.stderr.write('{CANARY}-token AKIA{CANARY}'); sys.exit(1)",
            # Succeeds with output that is no credential document, holding the token
            f'print(\'{{"Version": 1, "AccessKeyId": "{CANARY}-token"\')',
            f'print(\'{{"Version": 1, "SessionToken": "{CANARY}-token"}}\')',
        ],
        ids=["fails", "not-json", "missing-keys"],
    )
    def test_nothing_a_credential_process_prints_reaches_the_terminal(
        self,
        home: Path,
        out_dir: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        caplog: pytest.LogCaptureFixture,
        script: str,
    ) -> None:
        require_botocore()
        caplog.set_level(logging.DEBUG)
        helper = self.helper(home, script)
        with (home / ".aws" / "config").open("a", encoding="utf-8") as config:
            config.write(f"\n[profile process]\ncredential_process = {helper}\n")
        done = CliRunner().invoke(
            cli,
            [
                "agentcore",
                "snapshot",
                "--profile",
                "process",
                "--region",
                REGION,
                "--output",
                str(out_dir / "snap.json"),
            ],
        )
        captured = capsys.readouterr()
        assert done.exit_code == aws.EXIT_FAILED, done.output
        assert "the credentials of the profile could not be read (" in done.output
        for text in (done.output, captured.out, captured.err, caplog.text):
            assert CANARY not in text
        assert list(out_dir.iterdir()) == []

    def test_a_credential_process_that_succeeds_is_a_source_of_the_profile(
        self, home: Path, out_dir: Path, boto: aws._Botocore
    ) -> None:
        document = json.dumps(
            {"Version": 1, "AccessKeyId": FAKE_KEY, "SecretAccessKey": FAKE_SECRET}
        )
        helper = self.helper(home, f"print({document!r})")
        with (home / ".aws" / "config").open("a", encoding="utf-8") as config:
            config.write(f"\n[profile process]\ncredential_process = {helper}\n")
        session = aws.open_session(settings(out_dir, profile="process"), boto)
        credentials = session.get_credentials()
        assert credentials is not None and credentials.method == "custom-process"

    def test_a_config_file_that_does_not_parse_is_refused_with_code_2(
        self, home: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        (home / ".aws" / "config").write_text(
            f"[profile {PROFILE}\nregion = {CANARY}\n= x\n", encoding="utf-8"
        )
        done = CliRunner().invoke(cli, [*SNAPSHOT, "--output", str(out_dir / "snap.json")])
        assert done.exit_code == aws.EXIT_REFUSED, done.output
        assert "~/.aws/config or ~/.aws/credentials cannot be read" in done.output
        assert CANARY not in done.output
        assert done.exception is None or isinstance(done.exception, SystemExit)

    @writes_private_files
    def test_an_output_under_a_home_that_cannot_be_found_is_refused_with_code_2(
        self, home: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``--output ~/x/s.json`` with no home directory: the collector's own refusal, not
        "unexpected RuntimeError", and no session is created."""

        def no_home(*_: object, **__: object) -> Path:
            raise RuntimeError("Could not determine home directory.")

        def no_session(*_: object, **__: object) -> None:
            raise AssertionError("a session was created")

        monkeypatch.setattr(Path, "home", staticmethod(no_home))
        monkeypatch.setattr(Path, "expanduser", no_home)
        monkeypatch.setattr(aws, "open_session", no_session)
        done = CliRunner().invoke(cli, [*SNAPSHOT, "--output", "~/x/s.json"])
        assert done.exit_code == aws.EXIT_REFUSED == 2, done.output
        assert aws.NO_HOME_DIRECTORY in done.output
        assert "unexpected" not in done.output
        assert done.exception is None or isinstance(done.exception, SystemExit)

    def test_a_source_profile_named_default_is_followed(
        self, home: Path, out_dir: Path, boto: aws._Botocore
    ) -> None:
        # Only the profile on the command line may not be default; a chain the user
        # wrote may start from it
        with (home / ".aws" / "config").open("a", encoding="utf-8") as config:
            config.write(
                f"\n[profile from-default]\nrole_arn = arn:aws:iam::{ACCOUNT}:role/c\n"
                "source_profile = default\n"
            )
        session = aws.open_session(settings(out_dir, profile="from-default"), boto)
        credentials = session.get_credentials()
        assert credentials is not None and credentials.method == "assume-role"

    @pytest.mark.parametrize(
        ("variables", "system", "expected"),
        [
            ({}, {}, None),
            (
                {"HTTPS_PROXY": f"http://user:{CANARY}@proxy:3128"},
                {},
                "Honouring the network settings of this machine: HTTPS_PROXY.",
            ),
            (
                {"https_proxy": "http://proxy:3128", "AWS_CA_BUNDLE": f"/{CANARY}.pem"},
                {},
                "Honouring the network settings of this machine: HTTPS_PROXY, AWS_CA_BUNDLE.",
            ),
            (
                {},
                {"https": f"http://{CANARY}:3128"},
                "Honouring the network settings of this machine: the system's proxy settings.",
            ),
        ],
    )
    def test_the_network_settings_honoured_are_said_by_name_before_any_request(
        self,
        home: Path,
        out_dir: Path,
        boto: aws._Botocore,
        monkeypatch: pytest.MonkeyPatch,
        variables: dict[str, str],
        system: dict[str, str],
        expected: str | None,
    ) -> None:
        for name, value in variables.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(aws.urllib.request, "getproxies", lambda: system)
        said: list[str] = []
        aws.open_session(settings(out_dir), boto, said.append)
        assert said == ([] if expected is None else [expected])
        assert all(CANARY not in line for line in said)

    def test_a_ca_bundle_of_the_profile_is_said(
        self, home: Path, out_dir: Path, boto: aws._Botocore
    ) -> None:
        with (home / ".aws" / "config").open("a", encoding="utf-8") as config:
            config.write(f"\n[profile bundled]\nca_bundle = {home}/ca.pem\n")
        with (home / ".aws" / "credentials").open("a", encoding="utf-8") as credentials:
            credentials.write(
                f"\n[bundled]\naws_access_key_id = {FAKE_KEY}\n"
                f"aws_secret_access_key = {FAKE_SECRET}\n"
            )
        said: list[str] = []
        aws.open_session(settings(out_dir, profile="bundled"), boto, said.append)
        assert said == ["Honouring the network settings of this machine: ca_bundle of the profile."]

    def test_the_root_user_is_refused_and_nothing_is_written(
        self, home: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        entries = edit(
            recording()[:1],
            "get-caller-identity",
            lambda entry: entry["response"].update(Arn=f"arn:aws:iam::{ACCOUNT}:root"),
        )
        with pytest.raises(aws.RefusedError, match="root user"):
            run(monkeypatch, out_dir, entries)
        assert list(out_dir.iterdir()) == []

    def test_credentials_of_another_partition_are_refused(
        self, home: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        entries = edit(
            recording()[:1],
            "get-caller-identity",
            lambda entry: entry["response"].update(
                Arn=f"arn:aws-cn:sts::{ACCOUNT}:assumed-role/x/y"
            ),
        )
        with pytest.raises(aws.RefusedError, match="partition"):
            run(monkeypatch, out_dir, entries)

    def test_a_failed_caller_identity_writes_nothing(
        self, home: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        entry = {**recording()[0], "error_code": "ExpiredToken", "error_message": CANARY}
        with pytest.raises(aws.CollectorError) as raised:
            run(monkeypatch, out_dir, [entry])
        assert raised.value.exit_code == aws.EXIT_FAILED
        assert "ExpiredToken" in str(raised.value) and CANARY not in str(raised.value)
        assert list(out_dir.iterdir()) == []


# ---------------------------------------------------------------------------
# Settings and the file
# ---------------------------------------------------------------------------


class TestSettings:
    @pytest.mark.parametrize("region", [None, "", "us-west", "US-WEST-2", "xx-nowhere-9"])
    def test_a_region_botocore_does_not_list_is_refused(
        self, boto: aws._Botocore, region: object
    ) -> None:
        with pytest.raises(aws.RefusedError):
            aws.partition_of(region, boto)

    def test_the_partition_comes_from_botocore_s_endpoint_data(self, boto: aws._Botocore) -> None:
        assert aws.partition_of("us-west-2", boto) == ("us-west-2", "aws")
        assert aws.partition_of("cn-north-1", boto) == ("cn-north-1", "aws-cn")
        assert aws.partition_of("us-gov-west-1", boto) == ("us-gov-west-1", "aws-us-gov")

    @writes_private_files
    def test_the_default_file_goes_into_a_private_directory_of_the_home(
        self, home: Path, boto: aws._Botocore
    ) -> None:
        path, default = aws.check_output(None, REGION, allow_inside_git=False, now=NOW)
        assert path == home / "threatcode-snapshots" / "agentcore-us-west-2-20261124T120000Z.json"
        assert default
        aws.write_snapshot(path, b"{}\n", create_directory=True)
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    @writes_private_files
    def test_a_default_directory_others_can_read_is_refused(self, home: Path) -> None:
        directory = home / "threatcode-snapshots"
        directory.mkdir(mode=0o755)
        os.chmod(directory, 0o755)
        with pytest.raises(aws.RefusedError, match="chmod 700"):
            aws.check_output(None, REGION, allow_inside_git=False, now=NOW)

    @writes_private_files
    def test_a_directory_others_can_write_is_refused(self, out_dir: Path) -> None:
        os.chmod(out_dir, 0o777)
        with pytest.raises(aws.RefusedError, match="writable by others"):
            aws.check_output(out_dir / "s.json", REGION, allow_inside_git=False, now=NOW)

    def test_an_existing_file_or_link_is_never_overwritten(self, out_dir: Path) -> None:
        existing = out_dir / "s.json"
        existing.write_text("keep me", encoding="utf-8")
        link = out_dir / "link.json"
        link.symlink_to(out_dir / "missing.json")
        for path in (existing, link):
            with pytest.raises(aws.RefusedError, match="never overwrites"):
                aws.check_output(path, REGION, allow_inside_git=False, now=NOW)
        assert existing.read_text(encoding="utf-8") == "keep me"

    def test_a_missing_directory_or_a_linked_one_is_refused(self, out_dir: Path) -> None:
        with pytest.raises(aws.RefusedError, match="does not exist"):
            aws.check_output(out_dir / "no" / "s.json", REGION, allow_inside_git=False, now=NOW)
        linked = out_dir.parent / "linked"
        linked.symlink_to(out_dir)
        with pytest.raises(aws.RefusedError, match="symbolic link"):
            aws.check_output(linked / "s.json", REGION, allow_inside_git=False, now=NOW)

    @writes_private_files
    def test_a_path_inside_git_is_refused_unless_allowed(self, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        (repo / "sub").mkdir(mode=0o700)
        inside = repo / "sub" / "s.json"
        with pytest.raises(aws.RefusedError, match="git work tree"):
            aws.check_output(inside, REGION, allow_inside_git=False, now=NOW)
        assert aws.check_output(inside, REGION, allow_inside_git=True, now=NOW)[0] == inside
        # Through a link from outside
        outside = tmp_path / "outside"
        outside.symlink_to(repo / "sub")
        with pytest.raises(aws.RefusedError, match="git work tree"):
            aws.refuse_inside_git(outside / "s.json")

    @writes_private_files
    def test_the_default_path_is_checked_for_git_too(self, home: Path) -> None:
        (home / ".git").mkdir()
        with pytest.raises(aws.RefusedError, match="git work tree"):
            aws.check_output(None, REGION, allow_inside_git=False, now=NOW)

    @writes_private_files
    def test_a_file_that_appears_meanwhile_is_not_overwritten(self, out_dir: Path) -> None:
        path = out_dir / "s.json"
        path.write_text("someone else", encoding="utf-8")
        with pytest.raises(aws.RefusedError, match="never overwrites"):
            aws.write_snapshot(path, b"{}", create_directory=False)
        assert path.read_text(encoding="utf-8") == "someone else"

    @writes_private_files
    def test_a_link_put_in_place_of_the_directory_is_refused(self, out_dir: Path) -> None:
        linked = out_dir.parent / "swapped"
        linked.symlink_to(out_dir)
        with pytest.raises(aws.CollectorError, match="cannot be opened"):
            aws.write_snapshot(linked / "s.json", b"{}", create_directory=False)
        assert list(out_dir.iterdir()) == []

    @writes_private_files
    def test_a_write_that_fails_removes_the_file(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def failing(handle: int, data: Any) -> int:
            raise OSError("disk full")

        monkeypatch.setattr(aws.os, "write", failing)
        with pytest.raises(OSError):
            aws.write_snapshot(out_dir / "s.json", b"{}", create_directory=False)
        assert list(out_dir.iterdir()) == []

    @writes_private_files
    @pytest.mark.parametrize("umask", [0o000, 0o277])
    def test_the_file_and_the_directory_are_private_whatever_the_umask(
        self, home: Path, umask: int
    ) -> None:
        path, _ = aws.check_output(None, REGION, allow_inside_git=False, now=NOW)
        previous = os.umask(umask)
        try:
            aws.write_snapshot(path, b"{}", create_directory=True)
        finally:
            os.umask(previous)
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert path.read_bytes() == b"{}"


# ---------------------------------------------------------------------------
# A collection
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("home")
class TestCollection:
    def test_the_recorded_account_is_collected_in_order_and_written(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        result, stubs, said = run(monkeypatch, out_dir)
        stubs.assert_done()
        assert result.complete and result.exit_code == aws.EXIT_COMPLETE
        assert result.gaps == ()
        path = out_dir / "snap.json"
        assert result.path == path
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        snapshot = load_snapshot(path.read_bytes())
        assert snapshot.complete
        assert snapshot.source.account_ids == "replaced"
        assert snapshot.source.account == "000000000000"
        made = [(call.service, call.operation) for call in snapshot.calls]
        botocore = require_botocore()
        expected = []
        for entry in recording():
            service = CLI_SERVICES.get(entry["service"], entry["service"])
            model_operation = [
                op
                for op in spec_names(service)
                if botocore.xform_name(op, "-") == entry["operation"]
            ]
            expected.append((service, model_operation[0]))
        assert made == expected
        text = path.read_text(encoding="utf-8")
        assert ACCOUNT not in text
        assert CANARY not in text
        assert all(CANARY not in line for line in said)

    def test_the_filter_and_the_scope_of_each_read_are_those_of_the_spec(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        run(monkeypatch, out_dir, keep_account_ids=True)
        for service, operation, parameters, _ in calls_of(out_dir / "snap.json"):
            spec_for(service, operation).check_parameters(parameters)
        (details,) = [
            parameters
            for _, operation, parameters, _ in calls_of(out_dir / "snap.json")
            if operation == "GetAccountAuthorizationDetails"
        ]
        assert details == {"Filter": ["Role", "LocalManagedPolicy"]}

    def test_a_vendored_aws_managed_policy_is_not_read(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        run(monkeypatch, out_dir, keep_account_ids=True)
        arns = {
            parameters["PolicyArn"]
            for _, operation, parameters, _ in calls_of(out_dir / "snap.json")
            if operation in ("GetPolicy", "GetPolicyVersion")
        }
        assert arns == {"arn:aws:iam::aws:policy/ThreatCodeFixtureNotVendored"}

    def test_each_bucket_policy_is_read_in_the_bucket_s_own_region(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        _, stubs, _ = run(monkeypatch, out_dir)
        stubs.assert_done()
        buckets = [
            parameters["Bucket"]
            for _, operation, parameters, _ in calls_of(out_dir / "snap.json")
            if operation == "GetBucketPolicy"
        ]
        assert buckets == ["agent-data-here", "agent-data-elsewhere"]
        assert stubs.clients["s3@eu-west-1"].meta.endpoint_url == (
            "https://s3.eu-west-1.amazonaws.com"
        )

    @pytest.mark.parametrize(
        ("bucket_region", "reason"),
        [
            (None, "region_unknown"),
            ("xx-nowhere-9", "region_unknown"),
            ("cn-north-1", "region_of_another_partition"),
        ],
    )
    def test_a_bucket_of_no_known_region_of_the_partition_is_not_read_and_the_run_goes_on(
        self,
        out_dir: Path,
        monkeypatch: pytest.MonkeyPatch,
        bucket_region: str | None,
        reason: str,
    ) -> None:
        require_botocore()

        def change(entry: dict[str, Any]) -> None:
            bucket = entry["response"]["Buckets"][1]
            bucket.pop("BucketRegion")
            if bucket_region is not None:
                bucket["BucketRegion"] = bucket_region

        entries = [
            entry
            for entry in edit(recording(), "list-buckets", change)
            if entry.get("region") != "eu-west-1"
        ]
        result, stubs, said = run(monkeypatch, out_dir, entries)
        stubs.assert_done()
        assert result.exit_code == aws.EXIT_INCOMPLETE
        assert f"s3 GetBucketPolicy: not_made ({reason})" in result.gaps
        policies = calls_of(result.path)
        not_made = [
            (parameters, outcome)
            for _, operation, parameters, outcome in policies
            if operation == "GetBucketPolicy" and outcome["outcome"] == "not_made"
        ]
        assert not_made == [
            ({"Bucket": "agent-data-elsewhere"}, {"outcome": "not_made", "reason": reason})
        ]
        assert [line for line in said if "not made" in line]

    def test_an_environment_keeps_names_and_only_values_that_name_a_resource_of_the_run(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        run(monkeypatch, out_dir, keep_account_ids=True)
        path = out_dir / "snap.json"
        first, second = (result["pages"][0] for result in by_operation(path, "GetAgentRuntime"))
        assert first["data"]["environmentVariables"] == {
            "MEMORY_ID": "agent_memory-AbCdEf1234",
            "TABLE_NAME": "orders",
        }
        assert sorted(first["withheld"]) == [
            "environmentVariables.AWS_REGION",
            "environmentVariables.OPENAI_API_KEY",
            "environmentVariables.RUNTIME_VERSION",
        ]
        assert second["data"]["environmentVariables"] == {
            "MEMORY_ARN": f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:memory/"
            "agent_memory-AbCdEf1234"
        }
        assert second["withheld"] == ["environmentVariables.DB_PASSWORD"]
        (function,) = (
            result["pages"][0] for result in by_operation(path, "GetFunctionConfiguration")
        )
        assert function["data"]["Environment"]["Variables"] == {
            "TABLE_ARN": f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/orders",
            "BUCKET_ARN": "arn:aws:s3:::agent-data-here",
        }
        assert function["withheld"] == ["Environment.Variables.TOKEN"]
        assert CANARY not in path.read_text(encoding="utf-8")

    def test_a_secret_equal_to_no_resource_never_reaches_file_log_or_terminal(
        self,
        out_dir: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        require_botocore()
        caplog.set_level(logging.DEBUG)
        logging.getLogger().setLevel(logging.DEBUG)
        runner = CliRunner()
        stubs = Stubs(queues(recording()))
        stubs.install(monkeypatch)
        done = runner.invoke(
            cli,
            [
                "agentcore",
                "snapshot",
                "--profile",
                PROFILE,
                "--region",
                REGION,
                "--output",
                str(out_dir / "snap.json"),
            ],
        )
        assert done.exit_code == 0, done.output
        captured = capsys.readouterr()
        for text in (
            done.output,
            captured.out,
            captured.err,
            caplog.text,
            (out_dir / "snap.json").read_text(encoding="utf-8"),
        ):
            assert CANARY not in text
            assert FAKE_SECRET not in text
        assert done.output.strip().endswith(str(out_dir / "snap.json"))

    def test_botocore_s_debug_log_of_a_real_answer_holds_no_secret(
        self,
        home: Path,
        out_dir: Path,
        boto: aws._Botocore,
        caplog: pytest.LogCaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An answer parsed by botocore itself: its parser logs bodies at DEBUG."""
        require_botocore()
        awsrequest = importlib.import_module("botocore.awsrequest")
        secret = f"{CANARY}-parsed-env"
        body = json.dumps(
            {
                "FunctionName": "tool-fn",
                "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:tool-fn",
                "Environment": {"Variables": {"TOKEN": secret}},
            }
        ).encode()

        class Raw:
            def stream(self, **_: object) -> Iterator[bytes]:
                yield body

        def answer(request: Any) -> Any:
            return awsrequest.AWSResponse(
                request.url, 200, {"Content-Type": "application/json"}, Raw()
            )

        caplog.set_level(logging.DEBUG)
        boto = aws.require_extra()
        # As take_snapshot does for the whole run
        with aws.quiet_loggers():
            session = aws.open_session(settings(out_dir), boto)
            run_ = aws._Run(session, settings(out_dir), boto, lambda line: None)
            run_.scope = SCOPE
            client = run_._client("lambda")
            transport = Transport(answer=answer)
            client._endpoint.http_session = transport
            made = run_.call(
                "lambda",
                "GetFunctionConfiguration",
                FunctionName=f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:tool-fn",
            )
        assert transport.sent == [
            f"https://lambda.{REGION}.amazonaws.com/2015-03-31/functions/"
            f"arn%3Aaws%3Alambda%3A{REGION}%3A{ACCOUNT}%3Afunction%3Atool-fn/configuration"
        ]
        assert made.outcome == "ok"
        assert made.pages[0].withheld == ("Environment.Variables.TOKEN",)
        assert secret not in caplog.text
        assert secret not in repr(made)

    def test_an_iam_read_that_is_denied_is_written_and_incomplete(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        entries = edit(
            recording(),
            "get-account-authorization-details",
            lambda entry: entry.update(error_code="AccessDenied", error_message=CANARY),
        )
        entries = [e for e in entries if e["operation"] not in ("get-policy", "get-policy-version")]
        result, stubs, said = run(monkeypatch, out_dir, entries)
        stubs.assert_done()
        assert not result.complete and result.exit_code == aws.EXIT_INCOMPLETE
        assert result.gaps == ("iam GetAccountAuthorizationDetails: denied (AccessDenied)",)
        snapshot = load_snapshot((out_dir / "snap.json").read_bytes())
        assert not snapshot.complete
        assert said == [
            f"Reading IAM, AgentCore and the resources they name in {REGION}.",
            "  iam GetAccountAuthorizationDetails: denied (AccessDenied)",
        ]
        assert CANARY not in (out_dir / "snap.json").read_text(encoding="utf-8")

    @pytest.mark.parametrize(
        ("code", "outcome"),
        [
            ("ThrottlingException", "throttled"),
            ("AccessDeniedException", "denied"),
            ("InternalServerException", "failed"),
            ("Not A Code!", "failed"),
        ],
    )
    def test_an_error_becomes_its_outcome_with_the_code_only(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch, code: str, outcome: str
    ) -> None:
        require_botocore()

        def fail(entry: dict[str, Any]) -> None:
            entry.update(error_code=code, error_message=f"{CANARY} {ACCOUNT}")
            entry.pop("response", None)

        entries = edit(recording(), "list-memories", fail)
        entries = [e for e in entries if e["operation"] != "get-memory"]
        result, stubs, _ = run(monkeypatch, out_dir, entries)
        stubs.assert_done()
        (memories,) = by_operation(out_dir / "snap.json", "ListMemories")
        expected_code = code if " " not in code else "UnknownError"
        assert memories == {"outcome": outcome, "code": expected_code}
        assert result.exit_code == aws.EXIT_INCOMPLETE
        assert CANARY not in (out_dir / "snap.json").read_text(encoding="utf-8")

    def test_a_missing_thing_is_absent_and_complete(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        run(monkeypatch, out_dir)
        results = by_operation(out_dir / "snap.json", "GetResourcePolicy")
        assert {"outcome": "absent", "code": "ResourceNotFoundException"} in results
        assert {"outcome": "absent", "code": "PolicyNotFoundException"} in results

    @pytest.mark.parametrize("operation", ["get-policy", "get-policy-version"])
    def test_iam_s_code_for_a_policy_that_does_not_exist_is_absent(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch, operation: str
    ) -> None:
        """IAM sends ``NoSuchEntity``, the code of its model's ``NoSuchEntityException``
        shape, and botocore's ClientError carries that code (LAB-FIX-7, item 8)."""
        require_botocore()
        from tests.test_collector.botocore_support import service_model

        iam = service_model("iam")
        model = iam.operation_model(operation_of(iam, operation))
        assert "NoSuchEntity" in {error.error_code for error in model.error_shapes}
        entries = edit(
            recording(), operation, lambda entry: entry.update(error_code="NoSuchEntity")
        )
        if operation == "get-policy":
            # No version is read of a policy that does not exist
            entries = [entry for entry in entries if entry["operation"] != "get-policy-version"]
        for entry in entries:
            if entry["operation"] == operation:
                del entry["response"]
        result, stubs, _ = run(monkeypatch, out_dir, entries)
        stubs.assert_done()
        (policy,) = by_operation(out_dir / "snap.json", model.name)
        assert policy == {"outcome": "absent", "code": "NoSuchEntity"}
        assert not any(gap.startswith(f"iam {model.name}:") for gap in result.gaps)

    def test_an_absent_code_of_another_operation_is_a_failure(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        # NoSuchEntity means absent for IAM's GetPolicy, not for AgentCore's GetMemory
        entries = edit(
            recording(),
            "get-memory",
            lambda entry: entry.update(error_code="NoSuchEntity"),
        )
        result, _, _ = run(monkeypatch, out_dir, entries)
        (memory,) = by_operation(out_dir / "snap.json", "GetMemory")
        assert memory == {"outcome": "failed", "code": "NoSuchEntity"}
        assert not result.complete

    def test_a_connection_error_is_retried_then_a_failure_named_by_its_class(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        exceptions = importlib.import_module("botocore.exceptions")
        endpoint = importlib.import_module("botocore.endpoint")
        monkeypatch.setattr(endpoint.time, "sleep", lambda _: None)

        def refuse(request: Any) -> Any:
            raise exceptions.EndpointConnectionError(endpoint_url=f"https://{CANARY}")

        def on_client(service: str, client: Any) -> None:
            if service == "ecr":
                # No Stubber: each attempt goes through the guard to the transport
                stubs.stubbers["ecr"].deactivate()
                stubs.transports["ecr"].answer = refuse

        entries = [
            e
            for e in recording()
            if e["operation"] not in ("describe-repositories", "get-repository-policy")
        ]
        stubs = Stubs(queues(entries), on_client=on_client)
        stubs.install(monkeypatch)
        said: list[str] = []
        result = aws.take_snapshot(
            profile=PROFILE,
            region=REGION,
            output=out_dir / "snap.json",
            allow_inside_git=False,
            keep_account_ids=False,
            say=said.append,
            now=NOW,
        )
        (repositories,) = by_operation(out_dir / "snap.json", "DescribeRepositories")
        assert repositories == {"outcome": "failed", "code": "EndpointConnectionError"}
        sent = stubs.transports["ecr"].sent
        assert sent == [f"https://api.ecr.{REGION}.amazonaws.com/"] * aws.MAX_ATTEMPTS
        assert result.exit_code == aws.EXIT_INCOMPLETE
        assert all(CANARY not in line for line in said)

    def two_pages_of_runtimes(self) -> list[dict[str, Any]]:
        entries = recording()
        (listing,) = [e for e in entries if e["operation"] == "list-agent-runtimes"]
        first = json.loads(json.dumps(listing))
        first["response"]["nextToken"] = "page-two"
        second = json.loads(json.dumps(listing))
        second["arguments"] = ["--next-token", "page-two"]
        second["response"]["agentRuntimes"] = []
        position = entries.index(listing)
        return [*entries[:position], first, second, *entries[position + 1 :]]

    def test_paging_reads_every_page_through_the_guard(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        result, stubs, _ = run(monkeypatch, out_dir, self.two_pages_of_runtimes())
        stubs.assert_done()
        (listing,) = by_operation(out_dir / "snap.json", "ListAgentRuntimes")
        assert listing["outcome"] == "ok" and len(listing["pages"]) == 2
        assert result.complete

    def test_an_answer_without_a_member_its_model_requires_is_named_and_incomplete(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Review V5b (4): an answer that leaves out a member botocore's model requires
        (the role of a runtime) says nothing of it. The run names it as left out, ends as
        incomplete, and the scan of the file says the same (``allowlist.READ_REQUIRED``).
        Stubber checks every answer against the model, so the member is taken out of the
        parsed answer after the call, as a service that broke its model would give it."""
        require_botocore()
        dropped: list[str] = []

        def on_client(service: str, client: Any) -> None:
            if service != "bedrock-agentcore-control":
                return

            def drop(parsed: dict[str, Any], **_: object) -> None:
                if not dropped:
                    dropped.append(str(parsed.pop("roleArn")))

            client.meta.events.register(
                "after-call.bedrock-agentcore-control.GetAgentRuntime", drop
            )

        result, stubs, said = run(monkeypatch, out_dir, on_client=on_client)
        stubs.assert_done()
        assert dropped
        line = "bedrock-agentcore-control GetAgentRuntime: left out (roleArn)"
        assert result.gaps == (line,)
        assert result.exit_code == aws.EXIT_INCOMPLETE
        assert f"  {line}" in said
        snapshot = load_snapshot(result.path.read_bytes())
        assert not snapshot.complete
        gaps = [gap.sentence for gap in convert(snapshot).gaps]
        assert [gap for gap in gaps if "its value at roleArn" in gap]

    def test_every_request_of_the_buckets_carries_the_page_size(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """S3 answers the Region of each bucket only to a ListBuckets request that carries
        a parameter (botocore's model of ``Bucket.BucketRegion``), and a bucket's policy is
        read in its Region: every page is asked for with ``MaxBuckets``, the second with
        the token as well. Stubber compares each request with the recorded arguments."""
        require_botocore()
        entries = recording()
        (listing,) = [e for e in entries if e["operation"] == "list-buckets"]
        assert listing["arguments"] == ["--max-buckets", "1000"]
        first = json.loads(json.dumps(listing))
        first["response"]["Buckets"] = listing["response"]["Buckets"][:1]
        first["response"]["ContinuationToken"] = "page-two"
        second = json.loads(json.dumps(listing))
        second["arguments"] = ["--max-buckets", "1000", "--continuation-token", "page-two"]
        second["response"]["Buckets"] = listing["response"]["Buckets"][1:]
        position = entries.index(listing)
        result, stubs, _ = run(
            monkeypatch, out_dir, [*entries[:position], first, second, *entries[position + 1 :]]
        )
        stubs.assert_done()
        (buckets,) = by_operation(out_dir / "snap.json", "ListBuckets")
        assert buckets["outcome"] == "ok" and len(buckets["pages"]) == 2
        regions = [
            bucket["BucketRegion"]
            for page in buckets["pages"]
            for bucket in page["data"]["Buckets"]
        ]
        assert regions == ["us-west-2", "eu-west-1"]
        # The recorded call holds no paging parameter: the paginator sets them
        assert [p for _, op, p, _ in calls_of(out_dir / "snap.json") if op == "ListBuckets"] == [{}]
        assert result.complete

    def test_a_listing_of_buckets_without_the_page_size_is_refused_by_the_guard(self) -> None:
        spec = aws.spec_for("s3", "ListBuckets")
        assert spec.page_size_sent == 1000
        spec.check_parameters({})
        with pytest.raises(AllowlistError, match="'MaxBuckets' is required"):
            spec.check_parameters({}, request=True)
        spec.check_parameters({"MaxBuckets": 1000}, request=True)
        spec.check_parameters({"MaxBuckets": 1000, "ContinuationToken": "t"}, request=True)
        # No other operation is asked for a page size it does not need
        sent = {key for key, other in ALLOWLIST.items() if other.page_size_sent is not None}
        assert sent == {("s3", "ListBuckets")}
        # The guide says what is sent
        guide = (ROOT / "docs" / "agentcore.md").read_text(encoding="utf-8")
        assert f"buckets in pages of up to {spec.page_size_sent:,} on every request" in guide

    @pytest.mark.parametrize("cap", ["pages", "items"])
    def test_paging_past_a_cap_is_truncated(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch, cap: str
    ) -> None:
        require_botocore()
        real = aws.spec_for

        def capped(service: str, operation: str) -> OperationSpec:
            spec = real(service, operation)
            if operation != "ListAgentRuntimes":
                return spec
            return replace(spec, max_pages=1) if cap == "pages" else replace(spec, max_items=0)

        monkeypatch.setattr(aws, "spec_for", capped)
        entries = self.two_pages_of_runtimes()
        if cap == "items":
            # The first page is over the cap: the second is never asked for
            entries = [e for e in entries if e["arguments"] != ["--next-token", "page-two"]]
        result, stubs, said = run(monkeypatch, out_dir, entries)
        stubs.assert_done()
        (listing,) = by_operation(out_dir / "snap.json", "ListAgentRuntimes")
        assert listing["outcome"] == "truncated" and listing["cap"] == cap
        assert len(listing["pages"]) == 1
        assert result.exit_code == aws.EXIT_INCOMPLETE
        assert f"  bedrock-agentcore-control ListAgentRuntimes: truncated ({cap})" in said

    @pytest.mark.parametrize(
        ("listing", "change", "reading"),
        [
            (
                "list-buckets",
                lambda entry: entry["response"]["Buckets"][0].update(Name="Legacy_Bucket"),
                "get-bucket-policy",
            ),
            (
                "list-memories",
                lambda entry: entry["response"]["memories"][0].update(id="agent.memory"),
                "get-memory",
            ),
        ],
        ids=["legacy-bucket-name", "memory-id-off-the-pattern"],
    )
    def test_a_value_an_answer_gives_that_a_call_may_not_carry_is_a_call_not_made(
        self,
        out_dir: Path,
        monkeypatch: pytest.MonkeyPatch,
        listing: str,
        change: Callable[[dict[str, Any]], None],
        reading: str,
    ) -> None:
        require_botocore()
        entries = edit(recording(), listing, change)
        first = next(
            index
            for index, entry in enumerate(entries)
            if entry["operation"] == reading and "region" not in entry
        )
        del entries[first]
        result, stubs, _ = run(monkeypatch, out_dir, entries)
        stubs.assert_done()
        assert result.exit_code == aws.EXIT_INCOMPLETE
        (not_made,) = [
            (parameters, outcome)
            for _, _, parameters, outcome in calls_of(result.path)
            if outcome["outcome"] == "not_made"
        ]
        # The call holds none of the value it could not carry
        assert not_made == ({}, {"outcome": "not_made", "reason": "parameter_refused"})

    def test_a_parameter_the_collector_s_own_code_gets_wrong_stops_the_run(self) -> None:
        spec = spec_for("bedrock-agentcore-control", "ListCodeInterpreters")
        assert aws._only_a_value_refused(spec, {"type": "CUSTOM"})
        assert not aws._only_a_value_refused(spec, {"type": "SYSTEM"})
        assert not aws._only_a_value_refused(spec, {})
        assert not aws._only_a_value_refused(spec, {"type": "CUSTOM", "extra": "x"})
        memory = spec_for("bedrock-agentcore-control", "GetMemory")
        assert aws._only_a_value_refused(memory, {"memoryId": "agent.memory"})
        assert not aws._only_a_value_refused(memory, {})

    @staticmethod
    def target_naming(arn: str) -> list[dict[str, Any]]:
        def change(entry: dict[str, Any]) -> None:
            entry["response"]["targetConfiguration"]["mcp"]["lambda"]["lambdaArn"] = arn

        entries = edit(recording(), "get-gateway-target", change)
        return [e for e in entries if e["operation"] != "get-function-configuration"]

    @pytest.mark.parametrize(
        ("arn", "reason"),
        [
            # Review U's case: a function of another account, whose environment holds
            # the name of a role of this one
            ("arn:aws:lambda:us-west-2:999988887777:function:tool-fn", "another_account"),
            (f"arn:aws:lambda:eu-west-1:{ACCOUNT}:function:tool-fn", "another_region"),
            (f"arn:aws-cn:lambda:cn-north-1:{ACCOUNT}:function:tool-fn", "another_partition"),
        ],
    )
    def test_a_function_outside_the_run_s_account_or_region_is_never_called(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch, arn: str, reason: str
    ) -> None:
        require_botocore()
        result, stubs, said = run(monkeypatch, out_dir, self.target_naming(arn))
        stubs.assert_done()
        assert "lambda" not in stubs.clients
        assert result.exit_code == aws.EXIT_INCOMPLETE
        assert f"lambda GetFunctionConfiguration: not_made ({reason})" in result.gaps
        assert f"  lambda GetFunctionConfiguration: not made ({reason})" in said
        snapshot = load_snapshot(result.path.read_bytes())
        (function,) = [c for c in snapshot.calls if c.operation == "GetFunctionConfiguration"]
        assert function.result.outcome == "not_made"
        assert function.result.reason == reason  # type: ignore[union-attr]
        # Ids replaced one to one: the account of the ARN is still another than the run's
        account = str(function.parameters["FunctionName"]).split(":")[4]
        assert account != ACCOUNT
        assert (account == snapshot.source.account) is (reason != "another_account")
        converted = convert(snapshot)
        types = {change["type"] for change in converted.plan["resource_changes"]}  # type: ignore[union-attr]
        assert "aws_lambda_function" not in types
        (gap,) = [g for g in converted.gaps if "Lambda function the target calls" in g.sentence]
        assert "one account and one Region per run" in gap.sentence

    def test_a_function_named_without_an_arn_is_never_called(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        # AWS's model allows an ARN only; a name is no ARN, so the kept answer withholds
        # it, and the read of the function is a call not made with that reason (W-2)
        result, stubs, _ = run(monkeypatch, out_dir, self.target_naming("tool-fn"))
        stubs.assert_done()
        assert "lambda" not in stubs.clients
        assert by_operation(result.path, "GetFunctionConfiguration") == [
            {"outcome": "not_made", "reason": "value_withheld"}
        ]
        assert result.exit_code == aws.EXIT_INCOMPLETE
        (target,) = by_operation(result.path, "GetGatewayTarget")
        assert target["pages"][0]["withheld"] == ["targetConfiguration.mcp.lambda.lambdaArn"]

    def test_without_the_lambda_action_each_function_is_a_gap_and_the_run_is_incomplete(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A user who removes lambda:GetFunctionConfiguration from the shipped policy."""
        require_botocore()
        entries = edit(
            recording(),
            "get-function-configuration",
            lambda entry: entry.update(error_code="AccessDeniedException"),
        )
        result, stubs, _ = run(monkeypatch, out_dir, entries)
        stubs.assert_done()
        assert result.exit_code == aws.EXIT_INCOMPLETE
        assert result.gaps == ("lambda GetFunctionConfiguration: denied (AccessDeniedException)",)
        converted = convert(load_snapshot(result.path.read_bytes()))
        assert [g for g in converted.gaps if "configuration of the function" in g.sentence]

    def test_an_s3_answer_that_redirects_is_a_call_not_made_and_the_run_goes_on(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Review U-5: S3 answers 301 with another Region; botocore would follow it."""
        require_botocore()
        awsrequest = importlib.import_module("botocore.awsrequest")
        body = (
            b'<?xml version="1.0" encoding="UTF-8"?><Error><Code>PermanentRedirect</Code>'
            b"<Message>CANARY</Message><Endpoint>s3.eu-central-1.amazonaws.com</Endpoint>"
            b"</Error>"
        )

        class Raw:
            def stream(self, **_: object) -> Iterator[bytes]:
                yield body

        def moved(request: Any) -> Any:
            return awsrequest.AWSResponse(
                request.url, 301, {"x-amz-bucket-region": "eu-central-1"}, Raw()
            )

        def on_client(service: str, client: Any) -> None:
            if service == "s3" and client.meta.region_name == REGION:

                def unstub(**_: object) -> None:
                    # Every call after the listing goes through the guard to the transport
                    stubs.stubbers["s3"].deactivate()
                    stubs.transports["s3"].answer = moved

                client.meta.events.register("after-call.s3.ListBuckets", unstub)

        entries = [
            e
            for e in recording()
            if not (e["operation"] == "get-bucket-policy" and "region" not in e)
        ]
        stubs = Stubs(queues(entries), on_client=on_client)
        stubs.install(monkeypatch)
        said: list[str] = []
        result = aws.take_snapshot(
            profile=PROFILE,
            region=REGION,
            output=out_dir / "snap.json",
            allow_inside_git=False,
            keep_account_ids=False,
            say=said.append,
            now=NOW,
        )
        assert not stubs.queues
        for stubber in stubs.stubbers.values():
            stubber.assert_no_pending_responses()
        sent = stubs.transports["s3"].sent
        assert [urlsplit(url).hostname for url in sent] == [f"s3.{REGION}.amazonaws.com"]
        assert result.exit_code == aws.EXIT_INCOMPLETE
        assert by_operation(result.path, "GetBucketPolicy") == [
            {"outcome": "not_made", "reason": "follow_up_refused"},
            {"outcome": "absent", "code": "NoSuchBucketPolicy"},
        ]
        assert "  s3 GetBucketPolicy: not made (follow_up_refused)" in said
        assert by_operation(result.path, "ListTables")[0]["outcome"] == "ok"
        assert all(CANARY not in line for line in said)
        assert CANARY not in result.path.read_text(encoding="utf-8")

    def test_a_trust_policy_that_is_no_document_is_withheld_and_the_run_incomplete(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Review U-3: a value the analysis needs that does not fit its kind."""
        require_botocore()

        def change(entry: dict[str, Any]) -> None:
            entry["response"]["RoleDetailList"][0]["AssumeRolePolicyDocument"] = f"{CANARY} x"

        result, stubs, said = run(
            monkeypatch, out_dir, edit(recording(), "get-account-authorization-details", change)
        )
        stubs.assert_done()
        assert not result.complete and result.exit_code == aws.EXIT_INCOMPLETE
        line = (
            "iam GetAccountAuthorizationDetails: withheld "
            "(RoleDetailList[].AssumeRolePolicyDocument)"
        )
        assert result.gaps == (line,)
        assert f"  {line}" in said
        assert not load_snapshot(result.path.read_bytes()).complete
        assert CANARY not in result.path.read_text(encoding="utf-8")

    def test_account_ids_are_kept_when_asked(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        result, _, _ = run(monkeypatch, out_dir, keep_account_ids=True)
        assert result.account_ids == "kept"
        snapshot = load_snapshot((out_dir / "snap.json").read_bytes())
        assert snapshot.source.account == ACCOUNT

    def test_the_caller_is_never_written(
        self, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        run(monkeypatch, out_dir, keep_account_ids=True)
        text = (out_dir / "snap.json").read_text(encoding="utf-8")
        assert "assumed-role" not in text and "AIDAFIXTURE" not in text
        (identity,) = by_operation(out_dir / "snap.json", "GetCallerIdentity")
        assert identity == {"outcome": "ok", "pages": [{"data": {}, "withheld": []}]}


def spec_names(service: str) -> list[str]:
    from tests.test_collector.botocore_support import service_model

    return list(service_model(service).operation_names)


# ---------------------------------------------------------------------------
# The command line, with and without the aws extra
# ---------------------------------------------------------------------------


def clean_environment() -> dict[str, str]:
    kept = ("PATH", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT")
    return {name: os.environ[name] for name in kept if name in os.environ}


def child_environment(home: Path) -> dict[str, str]:
    """The environment of a ``threatcode`` child: ``clean_environment`` and ``home`` as its
    home directory, which ``Path.home()`` reads from ``USERPROFILE`` on Windows and from
    ``HOME`` elsewhere, so the child is the same on every platform."""
    return {
        **clean_environment(),
        "HOME": str(home),
        "USERPROFILE": str(home),
        "PYTHONPATH": str(ROOT / "src"),
    }


# ``-X utf8``: the child writes UTF-8 whatever the locale, as the parent reads it; ``-I``
# ignores PYTHONUTF8 and every other PYTHON* variable
CHILD_PYTHON = (sys.executable, "-I", "-X", "utf8")


BLOCKER = """
import importlib.abc, sys
class Block(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in ("boto3", "botocore"):
            raise ImportError(f"blocked: {name}")
        return None
sys.meta_path.insert(0, Block())
from threatcode.cli import cli
sys.argv = ["threatcode", *sys.argv[1:]]
try:
    cli()
finally:
    assert not any(m.split(".")[0] in ("boto3", "botocore") for m in sys.modules)
"""


def without_extra(tmp_path: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    """``threatcode`` in a process where boto3 and botocore cannot be imported."""
    home = tmp_path / "home-no-extra"
    home.mkdir(exist_ok=True)
    return subprocess.run(
        [*CHILD_PYTHON, "-c", BLOCKER, *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=tmp_path,
        env=child_environment(home),
        timeout=300,
    )


def _without_attribute(name: str) -> Callable[[pytest.MonkeyPatch], None]:
    def take_away(monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delattr(os, name, raising=False)

    return take_away


def _without_dir_fd(call: Callable[..., Any]) -> Callable[[pytest.MonkeyPatch], None]:
    def take_away(monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(os, "supports_dir_fd", os.supports_dir_fd - {call})

    return take_away


PRIVATE_FILE_CALLS: dict[str, Callable[[pytest.MonkeyPatch], None]] = {
    **{
        f"os.{name}": _without_attribute(name)
        for name in ("getuid", "fchmod", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC")
    },
    "dir_fd of os.open": _without_dir_fd(os.open),
    "dir_fd of os.unlink": _without_dir_fd(os.unlink),
}
"""What Windows lacks of the calls ``write_snapshot`` takes, each taken away on its own."""


class TestCommandLine:
    def test_policy_prints_the_shipped_policy(self) -> None:
        done = CliRunner().invoke(cli, ["agentcore", "policy"])
        assert done.exit_code == 0
        assert done.output == shipped_policy_text()

    def test_snapshot_without_the_extra_ends_with_the_install_hint(self, tmp_path: Path) -> None:
        done = without_extra(
            tmp_path, "agentcore", "snapshot", "--profile", PROFILE, "--region", REGION
        )
        assert done.returncode == aws.EXIT_REFUSED, done.stderr
        if aws.missing_for_private_files():
            # Where no snapshot can be written, that refusal comes first (see below)
            assert "cannot write a snapshot" in done.stderr
        else:
            assert aws.INSTALL_HINT in done.stderr
        assert "Traceback" not in done.stderr

    @pytest.mark.parametrize("missing", list(PRIVATE_FILE_CALLS))
    def test_a_platform_without_a_call_of_the_private_file_refuses_before_anything(
        self, home: Path, monkeypatch: pytest.MonkeyPatch, missing: str
    ) -> None:
        """Windows lacks every one of these; any one missing is a refusal, with code 2,
        before botocore is loaded, a session is made or a path is checked."""
        PRIVATE_FILE_CALLS[missing](monkeypatch)
        touched: list[str] = []

        def must_not_run(name: str) -> Callable[..., Any]:
            def run(*_: object, **__: object) -> Any:
                touched.append(name)
                raise AssertionError(f"{name} ran on a platform that cannot write the file")

            return run

        for name in ("require_extra", "settle", "check_locally", "open_session", "write_snapshot"):
            monkeypatch.setattr(aws, name, must_not_run(name))
        done = CliRunner().invoke(cli, SNAPSHOT)
        assert done.exit_code == aws.EXIT_REFUSED == 2, done.output
        assert done.output.startswith("Error: this operating system cannot write a snapshot")
        assert "private to the user and safe from a link put in its place" in done.output
        assert missing in done.output
        assert touched == []
        assert list(home.iterdir()) == [home / ".aws"]

    def test_policy_and_scan_of_a_snapshot_need_neither_those_calls_nor_a_home(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for take_away in PRIVATE_FILE_CALLS.values():
            take_away(monkeypatch)
        assert len(aws.missing_for_private_files()) == len(PRIVATE_FILE_CALLS)

        def no_home() -> Path:
            raise RuntimeError("Could not determine home directory.")

        monkeypatch.setattr(Path, "home", staticmethod(no_home))
        monkeypatch.delenv("CI", raising=False)  # the home is searched for a config outside CI
        done = CliRunner().invoke(cli, ["agentcore", "policy"])
        assert done.exit_code == 0, done.output
        assert done.output == shipped_policy_text()
        snapshot = ROOT / "tests" / "fixtures" / "agentcore_snapshot" / "deployed_stack"
        done = CliRunner().invoke(
            cli, ["scan", str(snapshot / "snapshot.json"), "--no-llm", "--format", "json"]
        )
        # 1: the deployed stack's high findings meet the default gate
        assert done.exit_code == 1, done.output
        assert json.loads(done.stdout)["threats"]

    def test_policy_and_scan_run_without_the_extra(self, tmp_path: Path) -> None:
        done = without_extra(tmp_path, "agentcore", "policy")
        assert done.returncode == 0, done.stderr
        assert done.stdout == shipped_policy_text()
        plan = ROOT / "tests" / "fixtures" / "agentcore" / "deployed_stack" / "plan.json"
        done = without_extra(tmp_path, "scan", str(plan), "--no-llm", "--format", "json")
        # 1: the deployed stack's high findings meet the default gate
        assert done.returncode == 1, done.stderr
        assert json.loads(done.stdout)

    # 2 is 1.0.0's code of an incomplete scan (step 10 of the port; the branch's 3)
    @pytest.mark.parametrize(("case", "code"), [("deployed_stack", 1), ("runtime_denied", 2)])
    def test_a_snapshot_scans_alike_without_the_extra(
        self, tmp_path: Path, case: str, code: int
    ) -> None:
        """Review U-7: scanning a snapshot needs no botocore, and loses no check of it.

        ``runtime_denied`` ends with code 2 with or without botocore because a read of it
        was denied; a complete snapshot ends on its findings, with the same report."""
        snapshot = ROOT / "tests" / "fixtures" / "agentcore_snapshot" / case / "snapshot.json"
        arguments = ("scan", str(snapshot), "--no-llm", "--format", "json")
        blocked = without_extra(tmp_path, *arguments)
        assert blocked.returncode == code, blocked.stderr
        with_extra = subprocess.run(
            [*CHILD_PYTHON, "-m", "threatcode", *arguments],
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=tmp_path,
            env=child_environment(tmp_path),
            timeout=300,
        )
        assert with_extra.returncode == code, with_extra.stderr

        def findings(text: str) -> object:
            report = json.loads(text)
            return [report["threats"], report.get("not_evaluable")]

        assert findings(blocked.stdout) == findings(with_extra.stdout)

    def test_a_refusal_ends_with_code_2_before_any_call(
        self, home: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        stubs = Stubs({})
        stubs.install(monkeypatch)
        for arguments in (
            ["--profile", "default", "--region", REGION],
            ["--profile", PROFILE, "--region", "xx-nowhere-9"],
            ["--profile", "sourced", "--region", REGION],
        ):
            done = CliRunner().invoke(cli, ["agentcore", "snapshot", *arguments])
            assert done.exit_code == aws.EXIT_REFUSED, done.output
            assert done.output.startswith("Error: ")
        assert stubs.clients == {}

    def test_a_request_the_guard_refuses_mid_call_is_a_call_not_made_and_the_run_goes_on(
        self, home: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()

        def redirect(request: Any, **_: object) -> None:
            request.url = "https://evil.example.com/"

        def on_client(service: str, client: Any) -> None:
            if service == "ecr":
                stubs.stubbers["ecr"].deactivate()
                client.meta.events.register("before-sign", redirect)

        entries = [
            e
            for e in recording()
            if e["operation"] not in ("describe-repositories", "get-repository-policy")
        ]
        stubs = Stubs(queues(entries), on_client=on_client)
        stubs.install(monkeypatch)
        path = out_dir / "snap.json"
        done = CliRunner().invoke(
            cli,
            [*SNAPSHOT, "--output", str(path)],
        )
        # A handler that rewrites the URL after signing, as a redirect does: the guard
        # refuses the request before it is sent, and that one call is not made
        assert done.exit_code == aws.EXIT_INCOMPLETE, done.output
        assert "ecr DescribeRepositories: not made (follow_up_refused)" in done.output
        assert done.exception is None or isinstance(done.exception, SystemExit)
        assert stubs.transports["ecr"].sent == []
        assert by_operation(path, "DescribeRepositories") == [
            {"outcome": "not_made", "reason": "follow_up_refused"}
        ]
        assert by_operation(path, "ListTables")[0]["outcome"] == "ok"

    def test_an_unexpected_error_ends_with_code_1_naming_its_class_only(
        self, home: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()

        def broken(*_: object, **__: object) -> Any:
            raise ValueError(CANARY)

        monkeypatch.setattr(aws, "_collect_agentcore", broken)
        Stubs(queues(recording()[:4])).install(monkeypatch)
        path = out_dir / "snap.json"
        done = CliRunner().invoke(
            cli,
            [*SNAPSHOT, "--output", str(path)],
        )
        assert done.exit_code == aws.EXIT_FAILED
        assert "ValueError" in done.output and CANARY not in done.output
        assert not path.exists()

    def test_a_missing_option_is_a_usage_error(self) -> None:
        done = CliRunner().invoke(cli, ["agentcore", "snapshot", "--region", REGION])
        assert done.exit_code == 2
        assert "--profile" in done.output

    def test_an_incomplete_snapshot_ends_with_code_3_and_names_each_gap(
        self, home: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        require_botocore()
        entries = edit(
            recording(),
            "list-harnesses",
            lambda entry: entry.update(error_code="ThrottlingException"),
        )
        Stubs(queues(entries)).install(monkeypatch)
        path = out_dir / "snap.json"
        done = CliRunner().invoke(
            cli,
            [*SNAPSHOT, "--output", str(path)],
        )
        assert done.exit_code == aws.EXIT_INCOMPLETE, done.output
        assert "bedrock-agentcore-control ListHarnesses: throttled (ThrottlingException)" in (
            done.output
        )
        assert path.exists()

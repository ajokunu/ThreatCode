"""Start ``aws``, ``terraform`` and ``docker``, and nothing else.

Every AWS CLI operation the lab uses is listed here, as read-only or as
changing. A script that only reads builds its ``Aws`` with
``allow_changes=False`` and then cannot start a changing operation at all; an
operation that is in neither list cannot be started by anyone. The lists are
also what the two operator policies in ``iam/`` are checked against. The one
other command is ``aws --version`` (``Aws.cli_version``), which asks AWS nothing.

No command is ever given to a shell: arguments are lists, the profile and the
Region are on every command line, and the environment comes from
``guard.child_environment``.

Nothing a child process writes reaches the terminal as it is. Standard output
and standard error of every child are read through pipes. What ``terraform``
and ``docker`` print is shown line by line after the scrubber's allowlist for
free text; an error message of AWS is kept for telling what kind of error it
was and is shown through the same allowlist, never as it arrived, because an
authorization error names the caller.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from labkit import guard, scrub

Operation = tuple[str, str]

# THE ALLOWLIST, part one: operations that only read.
READ_ONLY: Final[frozenset[Operation]] = frozenset(
    {
        ("sts", "get-caller-identity"),
        ("cloudformation", "describe-stacks"),
        ("cloudformation", "describe-stack-events"),
        ("cloudformation", "wait"),
        ("bedrock-agentcore-control", "list-agent-runtimes"),
        ("bedrock-agentcore-control", "get-agent-runtime"),
        ("bedrock-agentcore-control", "list-agent-runtime-endpoints"),
        ("bedrock-agentcore-control", "list-memories"),
        ("bedrock-agentcore-control", "get-memory"),
        ("bedrock-agentcore-control", "list-code-interpreters"),
        ("bedrock-agentcore-control", "get-code-interpreter"),
        ("bedrock-agentcore-control", "list-tags-for-resource"),
        ("bedrock-agentcore-control", "list-workload-identities"),
        ("bedrock-agentcore", "list-code-interpreter-sessions"),
        ("iam", "list-roles"),
        ("iam", "list-role-policies"),
        ("iam", "list-attached-role-policies"),
        ("iam", "list-role-tags"),
        ("iam", "get-policy"),
        ("iam", "get-policy-version"),
        ("ecr", "describe-repositories"),
        ("ecr", "list-tags-for-resource"),
        ("ecr", "get-login-password"),
        ("secretsmanager", "list-secrets"),
        ("logs", "describe-log-groups"),
        ("resourcegroupstaggingapi", "get-resources"),
        # What threatcode agentcore snapshot asks, which the recorder asks too (collector.CALLS)
        ("iam", "get-account-authorization-details"),
        ("bedrock-agentcore-control", "get-resource-policy"),
        ("bedrock-agentcore-control", "list-harnesses"),
        ("bedrock-agentcore-control", "get-harness"),
        ("bedrock-agentcore-control", "list-gateways"),
        ("bedrock-agentcore-control", "get-gateway"),
        ("bedrock-agentcore-control", "list-gateway-targets"),
        ("bedrock-agentcore-control", "get-gateway-target"),
        ("bedrock-agentcore-control", "list-browsers"),
        ("bedrock-agentcore-control", "get-browser"),
        ("bedrock-agentcore-control", "list-policy-engines"),
        ("bedrock-agentcore-control", "get-policy-engine"),
        ("bedrock-agentcore-control", "list-policies"),
        ("bedrock-agentcore-control", "list-oauth2-credential-providers"),
        ("bedrock-agentcore-control", "list-api-key-credential-providers"),
        ("secretsmanager", "get-resource-policy"),
        ("ecr", "get-repository-policy"),
        ("s3api", "list-buckets"),
        ("s3api", "get-bucket-policy"),
        ("dynamodb", "list-tables"),
        ("dynamodb", "get-resource-policy"),
        ("lambda", "get-function-configuration"),
    }
)

# THE ALLOWLIST, part two: operations that create, change or delete.
CHANGING: Final[frozenset[Operation]] = frozenset(
    {
        ("cloudformation", "deploy"),
        ("cloudformation", "delete-stack"),
        ("secretsmanager", "put-secret-value"),
        ("secretsmanager", "delete-secret"),
        ("bedrock-agentcore", "invoke-agent-runtime"),
        ("bedrock-agentcore", "stop-code-interpreter-session"),
        ("bedrock-agentcore-control", "delete-agent-runtime"),
        ("bedrock-agentcore-control", "delete-memory"),
        ("bedrock-agentcore-control", "delete-code-interpreter"),
        ("bedrock-agentcore-control", "delete-workload-identity"),
        ("iam", "delete-role-policy"),
        ("iam", "detach-role-policy"),
        ("iam", "delete-role"),
        ("ecr", "delete-repository"),
        ("logs", "delete-log-group"),
    }
)

_ERROR_LINE = re.compile(
    r"An error occurred \((?P<code>[A-Za-z0-9._]+)\) when calling the "
    r"(?P<operation>[A-Za-z0-9]+) operation(?: \(reached max retries: [0-9]+\))?: "
    r"(?P<message>.*)",
    re.DOTALL,
)
NOT_FOUND_CODES: Final = frozenset(
    {
        "ResourceNotFoundException",
        "NoSuchEntity",
        "NoSuchEntityException",
        "RepositoryNotFoundException",
        "ValidationError",  # CloudFormation: "Stack with id ... does not exist"
    }
)
DENIED_CODES: Final = frozenset(
    {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError"}
)

DEFAULT_TIMEOUT_SECONDS: Final = 300
_CLI_VERSION = re.compile(r"(?<![A-Za-z0-9])aws-cli/(?P<version>[0-9]{1,4}(?:\.[0-9]{1,6}){1,3})\b")


class OperationNotAllowedError(Exception):
    """A script tried to start something that is not on its allowlist."""


class ToolMissingError(Exception):
    """A program the script needs is not on PATH."""


_SAFE_CODE = re.compile(r"[A-Za-z][A-Za-z0-9._]{1,63}")
_MAX_SHOWN_MESSAGE_CHARS: Final = 600
# What a message is cut to before it is scrubbed: far more than is shown, and short enough
# that the scrubber, which is slow on a long run of characters without a space, stays quick
_MAX_SCRUBBED_MESSAGE_CHARS: Final = 8 * _MAX_SHOWN_MESSAGE_CHARS


@dataclass
class CommandFailedError(Exception):
    """A child process ended with an error.

    ``message`` is what the child wrote, as it arrived. It is read to tell what
    kind of error this is and is never shown: ``str()`` of the error, which is
    what the scripts print, holds the scrubbed message only.
    """

    tool: str
    what: str
    returncode: int
    code: str | None = None
    message: str = field(default="", repr=False)

    def __str__(self) -> str:
        detail = self.shown_message
        if self.code:
            detail = f"{self.shown_code}: {detail}" if detail else self.shown_code
        return f"{self.tool} {self.what} failed (exit {self.returncode}): {detail}"

    @property
    def shown_code(self) -> str:
        """The error code, if it has the shape of one; safe to show."""
        code = self.code or ""
        if _SAFE_CODE.fullmatch(code) is None or scrub.free_text(code) != code:
            return "an error code that was withheld" if code else "no error code"
        return code

    @property
    def shown_message(self) -> str:
        """The message through the allowlist for free text; safe to show (``shown_text``)."""
        return shown_text(self.message)

    @property
    def not_found(self) -> bool:
        if self.code == "ValidationError":
            return "does not exist" in self.message
        return self.code in NOT_FOUND_CODES

    @property
    def denied(self) -> bool:
        return self.code in DENIED_CODES


def _breaks_a_line(character: str) -> bool:
    # The control characters (Unicode category Cc) and every white space, which holds the
    # line and paragraph separators (Zl, Zp)
    code = ord(character)
    return code < 0x20 or 0x7F <= code < 0xA0 or character.isspace()


def one_line(text: str) -> str:
    """``text`` with every control character, line break and run of white space as one space."""
    return " ".join("".join(" " if _breaks_a_line(c) else c for c in text).split())


def shown_text(message: str) -> str:
    """A message of AWS through the allowlist for free text, on one line and cut; safe to show.

    A long message is first cut to a few times what is shown, at the last space, so that
    no word is shortened into something that passes the scrubber; what is left is
    scrubbed whole, and only then cut to what is shown.
    """
    text = one_line(message)
    cut = len(text) > _MAX_SCRUBBED_MESSAGE_CHARS
    if cut:
        text = text[: _MAX_SCRUBBED_MESSAGE_CHARS + 1].rpartition(" ")[0]
    text = scrub.free_text(text)
    if len(text) > _MAX_SHOWN_MESSAGE_CHARS:
        text = text[:_MAX_SHOWN_MESSAGE_CHARS].rsplit(" ", 1)[0]
        cut = True
    return f"{text} [cut]".lstrip() if cut else text


def require_tool(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        raise ToolMissingError(f"{name} is not on PATH; see the prerequisites in RUNBOOK.md")
    return found


def _error_parts(stderr: str) -> tuple[str | None, str]:
    """The error code and the message a failed AWS CLI call wrote, uncut and unscrubbed."""
    found = _ERROR_LINE.search(stderr)
    if found is None:
        return None, stderr.strip()
    return found.group("code"), found.group("message").strip()


@dataclass
class Aws:
    """The AWS CLI with one named profile and one Region.

    ``log`` receives one line per call: the service and the operation, never
    the arguments, which may hold names of the account's resources.
    """

    profile: str
    region: str
    allow_changes: bool = False
    log: Callable[[str], None] | None = None
    calls: list[Operation] = field(default_factory=list)

    def __post_init__(self) -> None:
        guard.check_profile(self.profile)
        guard.check_region(self.region)

    def command(self, service: str, operation: str, arguments: Sequence[str]) -> list[str]:
        """The argument list of one call, or an error if the call is not allowed."""
        pair = (service, operation)
        if pair in CHANGING:
            if not self.allow_changes:
                raise OperationNotAllowedError(
                    f"aws {service} {operation} changes resources, and this script only reads"
                )
        elif pair not in READ_ONLY:
            raise OperationNotAllowedError(f"aws {service} {operation} is not used by the lab")
        for argument in arguments:
            if not isinstance(argument, str):
                raise OperationNotAllowedError("every argument of an aws call must be text")
            if argument in ("--profile", "--region", "--endpoint-url", "--no-verify-ssl"):
                raise OperationNotAllowedError(f"{argument} is set by the runner only")
        return [
            "aws",
            service,
            operation,
            *arguments,
            "--profile",
            self.profile,
            "--region",
            self.region,
            "--no-cli-pager",
        ]

    def run(
        self,
        service: str,
        operation: str,
        *arguments: str,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        text_output: bool = False,
    ) -> Any:
        """Run one call. Returns the parsed JSON answer, or text with ``text_output``."""
        command = self.command(service, operation, arguments)
        if not text_output:
            command += ["--output", "json"]
        require_tool("aws")
        self.calls.append((service, operation))
        if self.log is not None:
            self.log(f"aws {service} {operation}")
        try:
            finished = subprocess.run(  # noqa: S603 - the AWS CLI with an argument list, no shell
                command,
                env=guard.child_environment("aws"),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise CommandFailedError(
                "aws", f"{service} {operation}", -1, "CliTimeout", f"no answer in {timeout} s"
            ) from exc
        if finished.returncode != 0:
            code, message = _error_parts(finished.stderr)
            raise CommandFailedError(
                "aws", f"{service} {operation}", finished.returncode, code, message
            )
        if text_output:
            return finished.stdout
        if not finished.stdout.strip():
            return {}
        try:
            return json.loads(finished.stdout)
        except json.JSONDecodeError as exc:
            raise CommandFailedError(
                "aws", f"{service} {operation}", 0, "NotJson", "the answer is not JSON"
            ) from exc

    def cli_version(self) -> str | None:
        """The version of the AWS CLI, from ``aws --version``, which asks AWS nothing; None
        when it does not say one. The recorder writes it beside a recording, because the
        CLI prints the members of its own models, which may be newer than botocore's."""
        require_tool("aws")
        try:
            finished = subprocess.run(  # noqa: S603 - found on PATH by require_tool
                ["aws", "--version"],  # noqa: S607
                env=guard.child_environment("aws"),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return None
        # Version 2 writes it to standard output, version 1 to standard error
        found = _CLI_VERSION.search(f"{finished.stdout}\n{finished.stderr}")
        return found.group("version") if finished.returncode == 0 and found else None

    def run_or_none(self, service: str, operation: str, *arguments: str) -> Any:
        """Like ``run``, but a resource that does not exist answers None."""
        try:
            return self.run(service, operation, *arguments)
        except CommandFailedError as exc:
            if exc.not_found:
                return None
            raise


Show = Callable[[str], None]
_CHILD_LINE_PREFIX: Final = "    | "


def _show_child_lines(text: str, show: Show) -> None:
    """Show what a child wrote, line by line, through the allowlist for free text."""
    for line in text.replace("\r", "\n").split("\n"):
        if line.strip():
            show(_CHILD_LINE_PREFIX + scrub.free_text(line.rstrip()))


def run_tool(
    tool: str,
    arguments: Sequence[str],
    *,
    cwd: Path | None = None,
    extra_environment: Mapping[str, str] | None = None,
    capture: bool = False,
    timeout: int | None = None,
    show: Show | None = None,
) -> str:
    """Run ``terraform`` or ``docker``.

    The child never writes to the terminal itself. With ``capture`` its standard
    output is returned for the caller to scrub and nothing is shown. Without it,
    every line of its standard output and standard error is shown through
    ``show`` (the scrubbing ``guard.say`` unless one is given) after the
    allowlist for free text.
    """
    if tool not in ("terraform", "docker"):
        raise OperationNotAllowedError(f"run_tool starts terraform and docker only, not {tool!r}")
    require_tool(tool)
    environment = guard.child_environment(tool, dict(extra_environment or {}))
    if capture:
        try:
            finished = subprocess.run(  # noqa: S603 - a lab tool with an argument list, no shell
                [tool, *arguments],
                cwd=cwd,
                env=environment,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise CommandFailedError(
                tool, arguments[0], -1, "Timeout", f"no end in {timeout} s"
            ) from exc
        if finished.returncode != 0:
            raise CommandFailedError(
                tool, arguments[0], finished.returncode, None, finished.stderr or ""
            )
        return finished.stdout or ""

    shown = guard.say if show is None else show
    process = subprocess.Popen(  # noqa: S603 - a lab tool with an argument list, no shell
        [tool, *arguments],
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,  # one pipe, so the lines keep their order
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    timed_out = threading.Event()

    def stop() -> None:
        timed_out.set()
        process.kill()

    timer = threading.Timer(timeout, stop) if timeout else None
    try:
        if timer is not None:
            timer.start()
        if process.stdout is not None:
            for line in process.stdout:
                _show_child_lines(line, shown)
        returncode = process.wait()
    finally:
        if timer is not None:
            timer.cancel()
        if process.poll() is None:
            process.kill()
            process.wait()
        if process.stdout is not None:
            process.stdout.close()
    if timed_out.is_set():
        raise CommandFailedError(tool, arguments[0], -1, "Timeout", f"no end in {timeout} s")
    if returncode != 0:
        raise CommandFailedError(tool, arguments[0], returncode, None, "see the lines above")
    return ""


def docker_login_to_ecr(aws: Aws, registry: str) -> None:
    """Log the local Docker engine in to the account's registry.

    The password goes from ``aws ecr get-login-password`` straight into
    ``docker login --password-stdin`` through a pipe. This process never reads
    it, and it is never on a command line.
    """
    require_tool("aws")
    require_tool("docker")
    get_password = aws.command("ecr", "get-login-password", [])
    aws.calls.append(("ecr", "get-login-password"))
    producer = subprocess.Popen(  # noqa: S603 - the AWS CLI with an argument list, no shell
        get_password,
        env=guard.child_environment("aws"),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        consumer = subprocess.run(  # noqa: S603 - found on PATH by require_tool
            ["docker", "login", "--username", "AWS", "--password-stdin", registry],  # noqa: S607
            env=guard.child_environment("docker"),
            stdin=producer.stdout,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
    finally:
        if producer.stdout is not None:
            producer.stdout.close()
        _, producer_error = producer.communicate(timeout=120)
    if producer.returncode != 0:
        code, message = _error_parts(producer_error.decode("utf-8", "replace"))
        raise CommandFailedError(
            "aws", "ecr get-login-password", producer.returncode, code, message
        )
    if consumer.returncode != 0:
        raise CommandFailedError("docker", "login", consumer.returncode, None, consumer.stderr)


def wait_until(
    done: Callable[[], bool],
    *,
    what: str,
    timeout_seconds: int = 900,
    interval_seconds: float = 10.0,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Poll ``done`` until it is true. It is asked before the first wait."""
    deadline = clock() + timeout_seconds
    while True:
        if done():
            return
        if clock() >= deadline:
            raise CommandFailedError(
                "wait", what, -1, "Timeout", f"not finished after {timeout_seconds} s"
            )
        sleep(interval_seconds)

"""Start ``aws``, ``terraform`` and ``docker``, and nothing else.

Every AWS CLI operation the lab uses is listed here, as read-only or as
changing. A script that only reads builds its ``Aws`` with
``allow_changes=False`` and then cannot start a changing operation at all; an
operation that is in neither list cannot be started by anyone. The lists are
also what ``iam/lab-operator-policy.json`` is checked against.

No command is ever given to a shell: arguments are lists, the profile and the
Region are on every command line, and the environment comes from
``guard.child_environment``.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from labkit import guard

Operation = tuple[str, str]

# THE ALLOWLIST, part one: operations that only read.
READ_ONLY: Final[frozenset[Operation]] = frozenset(
    {
        ("sts", "get-caller-identity"),
        ("cloudformation", "describe-stacks"),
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
        ("iam", "get-role"),
        ("iam", "list-role-policies"),
        ("iam", "get-role-policy"),
        ("iam", "list-attached-role-policies"),
        ("ecr", "describe-repositories"),
        ("ecr", "get-login-password"),
        ("secretsmanager", "list-secrets"),
        ("secretsmanager", "describe-secret"),
        ("logs", "describe-log-groups"),
        ("resourcegroupstaggingapi", "get-resources"),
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


class OperationNotAllowedError(Exception):
    """A script tried to start something that is not on its allowlist."""


class ToolMissingError(Exception):
    """A program the script needs is not on PATH."""


@dataclass
class CommandFailedError(Exception):
    """A child process ended with an error."""

    tool: str
    what: str
    returncode: int
    code: str | None = None
    message: str = ""

    def __str__(self) -> str:
        detail = f"{self.code}: {self.message}" if self.code else self.message
        return f"{self.tool} {self.what} failed (exit {self.returncode}): {detail.strip()}"

    @property
    def not_found(self) -> bool:
        if self.code == "ValidationError":
            return "does not exist" in self.message
        return self.code in NOT_FOUND_CODES

    @property
    def denied(self) -> bool:
        return self.code in DENIED_CODES


def require_tool(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        raise ToolMissingError(f"{name} is not on PATH; see the prerequisites in RUNBOOK.md")
    return found


def _error_parts(stderr: str) -> tuple[str | None, str]:
    found = _ERROR_LINE.search(stderr)
    if found is None:
        return None, stderr.strip()[-2000:]
    return found.group("code"), found.group("message").strip()[:2000]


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
            finished = subprocess.run(
                command,
                env=guard.child_environment("aws"),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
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

    def run_or_none(self, service: str, operation: str, *arguments: str) -> Any:
        """Like ``run``, but a resource that does not exist answers None."""
        try:
            return self.run(service, operation, *arguments)
        except CommandFailedError as exc:
            if exc.not_found:
                return None
            raise


def run_tool(
    tool: str,
    arguments: Sequence[str],
    *,
    cwd: Path | None = None,
    extra_environment: Mapping[str, str] | None = None,
    capture: bool = False,
    timeout: int | None = None,
) -> str:
    """Run ``terraform`` or ``docker``. Output goes to the terminal unless ``capture``."""
    if tool not in ("terraform", "docker"):
        raise OperationNotAllowedError(f"run_tool starts terraform and docker only, not {tool!r}")
    require_tool(tool)
    environment = guard.child_environment(tool, dict(extra_environment or {}))
    try:
        finished = subprocess.run(
            [tool, *arguments],
            cwd=cwd,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CommandFailedError(
            tool, arguments[0], -1, "Timeout", f"no end in {timeout} s"
        ) from exc
    if finished.returncode != 0:
        message = (finished.stderr or "").strip()[-2000:] if capture else "see the output above"
        raise CommandFailedError(tool, arguments[0], finished.returncode, None, message)
    return finished.stdout or ""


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
    producer = subprocess.Popen(
        get_password,
        env=guard.child_environment("aws"),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        consumer = subprocess.run(
            ["docker", "login", "--username", "AWS", "--password-stdin", registry],
            env=guard.child_environment("docker"),
            stdin=producer.stdout,
            capture_output=True,
            text=True,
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
        raise CommandFailedError(
            "docker", "login", consumer.returncode, None, consumer.stderr.strip()[-500:]
        )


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

"""Record read-only API answers about the deployed lab, scrubbed, for the collector step.

The planned ``threatcode agentcore snapshot`` command reads a deployed account
instead of a template. Its tests replay answers that were recorded once from a
real deployment, and this module makes that recording: it asks the read
operations below about the lab's own resources, and writes each answer through
the scrubber in fixture mode, so that ARNs stay ARNs with the documentation
account id in them.

What is recorded:

- only operations of ``runner.READ_ONLY``: this script is built without the
  right to start any other;
- only resources of this run: a list answer is cut down to the entries whose
  names start with the run's prefix before it is written, so nothing else in
  the account reaches a recording;
- no secret value: secrets are described, never read;
- the Terraform state of the run, when there is one, also scrubbed. It holds no
  secret value either, because the secrets are created empty.

``sts get-caller-identity`` is asked once and never stored.
"""

from __future__ import annotations

import datetime
import json
from collections.abc import Callable
from typing import Any, Final

from labkit import guard, naming, scrub
from labkit import record as run_record
from labkit.runner import Aws, CommandFailedError

Say = Callable[[str], None]

RECORDING_FORMAT: Final = 1


def _entries(answer: Any, key: str) -> list[dict[str, Any]]:
    values = answer.get(key) if isinstance(answer, dict) else None
    return [value for value in values or [] if isinstance(value, dict)]


def _text(item: dict[str, Any], key: str) -> str:
    value = item.get(key)
    return value if isinstance(value, str) else ""


class Recorder:
    """Asks, cuts list answers down to the run's own entries, and collects what to write."""

    def __init__(self, aws: Aws, names: naming.Names, say: Say) -> None:
        self.aws = aws
        self.names = names
        self.say = say
        self.files: dict[str, dict[str, Any]] = {}
        self.problems: list[str] = []
        self.resources = 0
        """How many resources of this run the list operations showed."""

    def _short(self, name: str) -> str:
        """A resource name without the run prefix and without the service's random suffix."""
        bare = name[len(self.names.prefix) :] if name.startswith(self.names.prefix) else name
        return bare.replace("/", "_")

    def _ask(self, file_name: str, service: str, operation: str, *arguments: str) -> Any:
        try:
            answer = self.aws.run(service, operation, *arguments)
        except CommandFailedError as exc:
            self.problems.append(f"{service} {operation}: {exc.shown_code}")
            self.say(f"  {service} {operation}: FAILED, {exc.shown_code}")
            return None
        self.files[file_name] = {
            "service": service,
            "operation": operation,
            "arguments": list(arguments),
            "response": answer,
        }
        return answer

    def _listed(
        self,
        file_name: str,
        service: str,
        operation: str,
        key: str,
        name_keys: tuple[str, ...],
        *arguments: str,
    ) -> list[dict[str, Any]]:
        """Run a list operation and keep only the entries of this run, in the file too."""
        answer = self._ask(file_name, service, operation, *arguments)
        if answer is None:
            return []
        own = [
            entry
            for entry in _entries(answer, key)
            if any(_text(entry, name_key).startswith(self.names.prefix) for name_key in name_keys)
        ]
        # Everything but the list itself (paging tokens, other lists) is dropped
        self.files[file_name]["response"] = {key: own}
        self.resources += len(own)
        return own

    def agentcore(self) -> None:
        control = "bedrock-agentcore-control"
        for runtime in self._listed(
            f"{control}.list-agent-runtimes.json",
            control,
            "list-agent-runtimes",
            "agentRuntimes",
            ("agentRuntimeName",),
        ):
            runtime_id = _text(runtime, "agentRuntimeId")
            short = self._short(_text(runtime, "agentRuntimeName"))
            detail = self._ask(
                f"{control}.get-agent-runtime.{short}.json",
                control,
                "get-agent-runtime",
                "--agent-runtime-id",
                runtime_id,
            )
            self._ask(
                f"{control}.list-agent-runtime-endpoints.{short}.json",
                control,
                "list-agent-runtime-endpoints",
                "--agent-runtime-id",
                runtime_id,
            )
            self._tags(control, short, _text(detail or {}, "agentRuntimeArn"))
        for memory in self._listed(
            f"{control}.list-memories.json", control, "list-memories", "memories", ("id",)
        ):
            memory_id = _text(memory, "id")
            short = self._short(memory_id).rsplit("-", 1)[0]
            self._ask(
                f"{control}.get-memory.{short}.json",
                control,
                "get-memory",
                "--memory-id",
                memory_id,
            )
            self._tags(control, short, _text(memory, "arn"))
        for interpreter in self._listed(
            f"{control}.list-code-interpreters.json",
            control,
            "list-code-interpreters",
            "codeInterpreterSummaries",
            ("name", "codeInterpreterId"),
            "--type",
            "CUSTOM",
        ):
            interpreter_id = _text(interpreter, "codeInterpreterId")
            short = self._short(interpreter_id).rsplit("-", 1)[0]
            self._ask(
                f"{control}.get-code-interpreter.{short}.json",
                control,
                "get-code-interpreter",
                "--code-interpreter-id",
                interpreter_id,
            )
            self._tags(control, short, _text(interpreter, "codeInterpreterArn"))

    def _tags(self, control: str, short: str, arn: str) -> None:
        if arn:
            self._ask(
                f"{control}.list-tags-for-resource.{short}.json",
                control,
                "list-tags-for-resource",
                "--resource-arn",
                arn,
            )

    def iam(self) -> None:
        for role in self._listed(
            "iam.list-roles.json", "iam", "list-roles", "Roles", ("RoleName",)
        ):
            role_name = _text(role, "RoleName")
            short = self._short(role_name)
            self._ask(f"iam.get-role.{short}.json", "iam", "get-role", "--role-name", role_name)
            policies = self._ask(
                f"iam.list-role-policies.{short}.json",
                "iam",
                "list-role-policies",
                "--role-name",
                role_name,
            )
            for policy_name in (policies or {}).get("PolicyNames") or []:
                if isinstance(policy_name, str):
                    self._ask(
                        f"iam.get-role-policy.{short}.{policy_name}.json",
                        "iam",
                        "get-role-policy",
                        "--role-name",
                        role_name,
                        "--policy-name",
                        policy_name,
                    )
            self._ask(
                f"iam.list-attached-role-policies.{short}.json",
                "iam",
                "list-attached-role-policies",
                "--role-name",
                role_name,
            )

    def others(self) -> None:
        self._listed(
            "ecr.describe-repositories.json",
            "ecr",
            "describe-repositories",
            "repositories",
            ("repositoryName",),
        )
        for secret in self._listed(
            "secretsmanager.list-secrets.json",
            "secretsmanager",
            "list-secrets",
            "SecretList",
            ("Name",),
        ):
            name = _text(secret, "Name")
            self._ask(
                f"secretsmanager.describe-secret.{self._short(name)}.json",
                "secretsmanager",
                "describe-secret",
                "--secret-id",
                name,
            )
        try:
            stack = self.aws.run_or_none(
                "cloudformation", "describe-stacks", "--stack-name", self.names.stack
            )
        except CommandFailedError as exc:
            self.problems.append(f"cloudformation describe-stacks: {exc.shown_code}")
            stack = None
        if stack is not None:
            # The outputs show what Ref returns for a runtime and a code interpreter
            self.files["cloudformation.describe-stacks.json"] = {
                "service": "cloudformation",
                "operation": "describe-stacks",
                "arguments": ["--stack-name", self.names.stack],
                "response": stack,
            }


def record(settings: guard.Settings, *, say: Say = guard.say) -> int:
    """Record the lab of this run. Read-only; writes scrubbed files into the run directory."""
    aws = Aws(settings.profile, settings.region, allow_changes=False)
    caller = guard.identify(aws.run("sts", "get-caller-identity"))
    guard.refuse_root(caller)
    # What is recorded is the account and Region the run was deployed to, and nothing else
    run_record.require(settings, caller)
    scrubber = scrub.Scrubber(
        account=caller.account,
        caller_texts=caller.identifying_texts(),
        mode=scrub.FIXTURE,
        known=settings.known_texts(),
    )
    say(f"Recording read-only answers about run {settings.run_id}.")
    recorder = Recorder(aws, settings.names, say)
    recorder.agentcore()
    recorder.iam()
    recorder.others()
    if not recorder.resources:
        say("No resource of this run was found; nothing was recorded.")
        for problem in recorder.problems:
            say(f"  PROBLEM: {problem}")
        return guard.EXIT_FAILED

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    target = guard.private_dir(settings, "collector")
    written: list[str] = []
    try:
        for file_name, content in sorted(recorder.files.items()):
            scrub.write_scrubbed(
                target / file_name,
                {"format": RECORDING_FORMAT, "recorded_utc": stamp, **content},
                scrubber,
            )
            written.append(file_name)
        state = settings.run_dir / "terraform" / "terraform.tfstate"
        if state.is_file():
            scrub.write_scrubbed(
                target / "terraform.tfstate.json",
                json.loads(state.read_text(encoding="utf-8")),
                scrubber,
            )
            written.append("terraform.tfstate.json")
        scrub.write_scrubbed(
            target / "index.json",
            {
                "format": RECORDING_FORMAT,
                "recorded_utc": stamp,
                "region": settings.region,
                "run_id": settings.run_id,
                "account": "the account id is replaced by 123456789012 in every file",
                "files": written,
                "problems": recorder.problems,
            },
            scrubber,
        )
    except (scrub.ScrubError, ValueError) as exc:
        say(f"STOPPED: {exc}")
        say(
            f"Files already written are in {guard.shown_path(target)}; delete them and report this."
        )
        return guard.EXIT_FAILED
    say(f"Wrote {len(written)} scrubbed files to {guard.shown_path(target)}")
    for problem in recorder.problems:
        say(f"  PROBLEM: {problem}")
    return guard.EXIT_FAILED if recorder.problems else guard.EXIT_OK

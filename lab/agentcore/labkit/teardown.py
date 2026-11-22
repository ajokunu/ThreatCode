"""Delete the lab of one run, and say what is left.

Three ways in, one way out:

- ``teardown_cloudformation`` deletes the stack and lets CloudFormation delete
  its resources in order;
- ``teardown_terraform`` runs ``terraform destroy`` on the state the deploy kept;
- ``panic`` needs neither: it finds the run's resources by name and by tag and
  deletes them one by one, and it also asks for the stack to be deleted if
  there is one.

Each of them first removes what no stack and no state knows about (code
interpreter sessions, the code interpreter the pass-role proof created), then
the log groups AgentCore made by itself, and ends with the inventory. The exit
code is that of the inventory: zero only when nothing remains and every place
could be looked at.

A delete call is made only for a resource whose name starts with the name
prefix of this run. That is checked again right before each call.
"""

from __future__ import annotations

import time
from collections.abc import Callable

from labkit import guard, inventory, naming, runner
from labkit.runner import Aws, CommandFailedError

Say = Callable[[str], None]

_STACK_WAIT_SECONDS = 1800
_RESOURCE_WAIT_SECONDS = 900
# A resource that is being created, changed or deleted refuses a second delete
_BUSY_CODES = frozenset({"ConflictException", "ResourceInUseException", "ValidationException"})


class NotOfThisRunError(Exception):
    """A delete was about to be made for something that is not of this run."""


def _own(names: naming.Names, name: str) -> str:
    """``name`` if it belongs to this run. Otherwise an error: nothing else is ever deleted."""
    bare = (
        name[len(naming.LOG_GROUP_PREFIX) :] if name.startswith(naming.LOG_GROUP_PREFIX) else name
    )
    if not bare.startswith(names.prefix):
        raise NotOfThisRunError(
            f"refusing to delete {name!r}: not a resource of run {names.run_id}"
        )
    return name


def _delete(
    aws: Aws, say: Say, what: str, name: str, service: str, operation: str, *arguments: str
) -> str | None:
    """Make one delete call. Returns a problem text, or None when it went through or was moot."""
    try:
        aws.run(service, operation, *arguments)
    except CommandFailedError as exc:
        if exc.not_found:
            return None
        if exc.code in _BUSY_CODES:
            say(f"  {what} {name}: busy ({exc.code}), will look again")
            return None
        say(f"  {what} {name}: FAILED, {exc.code or 'error'}")
        return f"could not delete {what} {name}: {exc.code or 'error'}"
    say(f"  {what} {name}: delete requested")
    return None


def stop_interpreter_sessions(aws: Aws, names: naming.Names, interpreter_id: str, say: Say) -> None:
    """Stop every running session of one lab code interpreter. Sessions bill while they run."""
    _own(names, interpreter_id)
    try:
        answer = aws.run(
            "bedrock-agentcore",
            "list-code-interpreter-sessions",
            "--code-interpreter-identifier",
            interpreter_id,
            "--status",
            "READY",
        )
    except CommandFailedError as exc:
        if not exc.not_found:
            say(f"  sessions of {interpreter_id}: could not list, {exc.code or 'error'}")
        return
    for item in answer.get("items") or []:
        session_id = item.get("sessionId") if isinstance(item, dict) else None
        if isinstance(session_id, str) and session_id:
            _delete(
                aws,
                say,
                "interpreter session of",
                interpreter_id,
                "bedrock-agentcore",
                "stop-code-interpreter-session",
                "--code-interpreter-identifier",
                interpreter_id,
                "--session-id",
                session_id,
            )


def delete_interpreter(aws: Aws, names: naming.Names, interpreter_id: str, say: Say) -> str | None:
    _own(names, interpreter_id)
    stop_interpreter_sessions(aws, names, interpreter_id, say)
    return _delete(
        aws,
        say,
        "code interpreter",
        interpreter_id,
        "bedrock-agentcore-control",
        "delete-code-interpreter",
        "--code-interpreter-id",
        interpreter_id,
    )


def _delete_role(aws: Aws, names: naming.Names, role_name: str, say: Say) -> str | None:
    _own(names, role_name)
    try:
        inline = aws.run_or_none("iam", "list-role-policies", "--role-name", role_name)
        attached = aws.run_or_none("iam", "list-attached-role-policies", "--role-name", role_name)
    except CommandFailedError as exc:
        return f"could not read the policies of role {role_name}: {exc.code or 'error'}"
    for policy_name in (inline or {}).get("PolicyNames") or []:
        if not isinstance(policy_name, str):
            continue
        problem = _delete(
            aws,
            say,
            "inline policy of",
            role_name,
            "iam",
            "delete-role-policy",
            "--role-name",
            role_name,
            "--policy-name",
            policy_name,
        )
        if problem:
            return problem
    for policy in (attached or {}).get("AttachedPolicies") or []:
        arn = policy.get("PolicyArn") if isinstance(policy, dict) else None
        if not isinstance(arn, str):
            continue
        problem = _delete(
            aws,
            say,
            "managed policy attachment of",
            role_name,
            "iam",
            "detach-role-policy",
            "--role-name",
            role_name,
            "--policy-arn",
            arn,
        )
        if problem:
            return problem
    return _delete(aws, say, "role", role_name, "iam", "delete-role", "--role-name", role_name)


# How each kind is deleted: what to call it, the service, the operation, the option that
# takes the identifier, and any further options. The order is the order of deletion.
_DELETIONS: tuple[tuple[str, str, str, str, str, tuple[str, ...]], ...] = (
    (
        inventory.RUNTIME,
        "runtime",
        "bedrock-agentcore-control",
        "delete-agent-runtime",
        "--agent-runtime-id",
        (),
    ),
    (inventory.MEMORY, "memory", "bedrock-agentcore-control", "delete-memory", "--memory-id", ()),
    (
        inventory.REPOSITORY,
        "repository",
        "ecr",
        "delete-repository",
        "--repository-name",
        ("--force",),
    ),
    (
        inventory.SECRET,
        "secret",
        "secretsmanager",
        "delete-secret",
        "--secret-id",
        ("--force-delete-without-recovery",),
    ),
    (inventory.ROLE, "role", "iam", "delete-role", "--role-name", ()),
    (inventory.LOG_GROUP, "log group", "logs", "delete-log-group", "--log-group-name", ()),
    (
        inventory.WORKLOAD_IDENTITY,
        "workload identity",
        "bedrock-agentcore-control",
        "delete-workload-identity",
        "--name",
        (),
    ),
)


def delete_found(
    aws: Aws,
    names: naming.Names,
    found: list[inventory.Found],
    say: Say,
    *,
    kinds: frozenset[str],
) -> list[str]:
    """Request the deletion of every found resource of the given kinds, in a safe order.

    Code interpreters go first, with their sessions; then runtimes and memories; then what
    they used. Returns the deletions that failed outright.
    """
    problems: list[str] = []
    for item in found:
        if item.kind == inventory.INTERPRETER and item.kind in kinds:
            problem = delete_interpreter(aws, names, item.identifier, say)
            if problem:
                problems.append(problem)
    for kind, what, service, operation, option, extra in _DELETIONS:
        if kind not in kinds:
            continue
        for item in found:
            if item.kind != kind:
                continue
            # A secret is deleted by ARN; its name is what says whose it is
            _own(names, item.name if kind == inventory.SECRET else item.identifier)
            if kind == inventory.ROLE:
                problem = _delete_role(aws, names, item.identifier, say)
            else:
                problem = _delete(
                    aws, say, what, item.name, service, operation, option, item.identifier, *extra
                )
            if problem:
                problems.append(problem)
    return problems


# What a deleted stack or a destroyed state can leave behind: the log groups AgentCore
# made by itself, and a secret that was scheduled for deletion instead of deleted
_OUTSIDE_ANY_STACK = frozenset({inventory.LOG_GROUP, inventory.SECRET})
_EVERYTHING = frozenset(
    {
        inventory.INTERPRETER,
        inventory.RUNTIME,
        inventory.MEMORY,
        inventory.REPOSITORY,
        inventory.SECRET,
        inventory.ROLE,
        inventory.LOG_GROUP,
        inventory.WORKLOAD_IDENTITY,
    }
)


def _delete_proof_leftovers(aws: Aws, names: naming.Names, say: Say) -> None:
    """Remove what the proofs may have left: sessions, and the pass-role code interpreter."""
    collector = inventory.Collector(aws, names)
    try:
        interpreters = collector.interpreters()
    except CommandFailedError as exc:
        say(f"  could not list code interpreters: {exc.code or 'error'}")
        return
    for item in interpreters:
        if item.identifier.startswith(f"{names.passrole_interpreter}-"):
            delete_interpreter(aws, names, item.identifier, say)
        else:
            stop_interpreter_sessions(aws, names, item.identifier, say)


def _sweep_until_gone(
    aws: Aws,
    names: naming.Names,
    say: Say,
    *,
    kinds: frozenset[str],
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Delete what is found of ``kinds`` and wait until none of it is listed any more.

    A delete that fails outright ends the wait: the inventory at the end reports
    what is left, and waiting would not change it.
    """

    def remaining() -> list[inventory.Found]:
        return [item for item in inventory.collect(aws, names).found if item.kind in kinds]

    def gone() -> bool:
        found = remaining()
        if not found:
            return True
        if delete_found(aws, names, found, say, kinds=kinds):
            return True
        # Many deletes take effect at once; look again before waiting
        return not remaining()

    try:
        runner.wait_until(
            gone,
            what="deletion of lab resources",
            timeout_seconds=_RESOURCE_WAIT_SECONDS,
            sleep=sleep,
        )
    except CommandFailedError as exc:
        say(f"  {exc}")


def finish(aws: Aws, settings: guard.Settings, say: Say) -> int:
    """The inventory after a teardown, and the exit code that goes with it."""
    result = inventory.collect(aws, settings.names)
    say("")
    say(inventory.render(result, f"run {settings.run_id}, after teardown"))
    if result.clean:
        say("Nothing of this run remains.")
        return guard.EXIT_OK
    say("")
    say("Something remains, or could not be checked.")
    say("Run bin/panic-teardown.sh, then bin/inventory.sh.")
    return guard.EXIT_REMAINS if result.found else guard.EXIT_FAILED


def teardown_cloudformation(aws: Aws, settings: guard.Settings, say: Say) -> int:
    names = settings.names
    say(f"Tearing down the CloudFormation lab of run {settings.run_id}.")
    _delete_proof_leftovers(aws, names, say)
    stack = aws.run_or_none("cloudformation", "describe-stacks", "--stack-name", names.stack)
    if stack is None:
        say(f"  stack {names.stack}: does not exist")
    else:
        say(f"  stack {names.stack}: deleting; this takes several minutes")
        aws.run("cloudformation", "delete-stack", "--stack-name", names.stack)
        try:
            aws.run(
                "cloudformation",
                "wait",
                "stack-delete-complete",
                "--stack-name",
                names.stack,
                timeout=_STACK_WAIT_SECONDS,
                text_output=True,
            )
        except CommandFailedError as exc:
            say(f"  stack {names.stack}: the delete did not complete ({exc.code or 'error'})")
    _sweep_until_gone(aws, names, say, kinds=_OUTSIDE_ANY_STACK)
    return finish(aws, settings, say)


def teardown_terraform(aws: Aws, settings: guard.Settings, say: Say) -> int:
    names = settings.names
    work = settings.run_dir / "terraform"
    say(f"Tearing down the Terraform lab of run {settings.run_id}.")
    _delete_proof_leftovers(aws, names, say)
    if not (work / "terraform.tfstate").is_file():
        say(f"  no Terraform state in {work}: nothing for terraform to destroy")
        say(
            "  if this run was deployed with Terraform from another directory or machine, "
            "use bin/panic-teardown.sh"
        )
    else:
        try:
            runner.run_tool(
                "terraform",
                ["destroy", "-input=false", "-auto-approve", *terraform_variables(settings, "v1")],
                cwd=work,
            )
        except CommandFailedError as exc:
            say(f"  terraform destroy failed: {exc}")
    _sweep_until_gone(aws, names, say, kinds=_OUTSIDE_ANY_STACK)
    return finish(aws, settings, say)


def panic(aws: Aws, settings: guard.Settings, say: Say) -> int:
    """Delete everything of this run by name and tag. Needs no template and no state."""
    names = settings.names
    say(f"Panic teardown of run {settings.run_id}: deleting by name and tag, without local state.")
    try:
        stack = aws.run_or_none("cloudformation", "describe-stacks", "--stack-name", names.stack)
    except CommandFailedError as exc:
        say(f"  could not look for the stack: {exc.code or 'error'}")
        stack = None
    if stack is not None:
        say(f"  stack {names.stack}: delete requested")
        try:
            aws.run("cloudformation", "delete-stack", "--stack-name", names.stack)
        except CommandFailedError as exc:
            say(f"  stack {names.stack}: FAILED, {exc.code or 'error'}")
    _sweep_until_gone(aws, names, say, kinds=_EVERYTHING)
    if stack is not None:
        try:
            aws.run(
                "cloudformation",
                "wait",
                "stack-delete-complete",
                "--stack-name",
                names.stack,
                timeout=_STACK_WAIT_SECONDS,
                text_output=True,
            )
        except CommandFailedError as exc:
            say(f"  stack {names.stack}: the delete did not complete ({exc.code or 'error'})")
    state = settings.run_dir / "terraform" / "terraform.tfstate"
    if state.is_file():
        say(f"  note: {state} now describes resources that are gone; delete that directory")
    return finish(aws, settings, say)


def terraform_variables(settings: guard.Settings, image_tag: str) -> list[str]:
    return [
        "-var",
        f"aws_profile={settings.profile}",
        "-var",
        f"aws_region={settings.region}",
        "-var",
        f"run_id={settings.run_id}",
        "-var",
        f"image_tag={image_tag}",
    ]

"""Delete the lab of one run, and say what is left.

Three ways in, one way out:

- ``teardown_cloudformation`` deletes the stack and lets CloudFormation delete
  its resources in order;
- ``teardown_terraform`` runs ``terraform destroy`` on the state the deploy kept;
- ``panic`` needs neither: it finds the run's resources by name and deletes
  them one by one, and it also asks for the stack to be deleted if there is
  one.

Each of them first removes what no stack and no state knows about (code
interpreter sessions, the code interpreter the pass-role proof created), then
the log groups AgentCore made by itself, and ends with the inventory. The exit
code is that of the inventory: zero only when nothing remains, every place
could be looked at, and the run record says that this is the Region and the
account the run was deployed to.

What may be deleted is decided three times over, right before each delete call:

1. the name starts with the prefix of this run (``_own``);
2. the name is one the lab itself creates (``inventory.is_lab_resource``): a
   role or a secret that somebody else named with the prefix is listed and
   left alone;
3. the resource carries both tags of this run, ``Project`` and ``RunId``. The
   tags are read from the service itself. The two kinds AgentCore creates on
   its own and that cannot be tagged, log groups and workload identities, go by
   their name, which is that of a lab runtime.

One kind is the run's by its tags alone: a code interpreter. A lab role may
create one under any name, and the permissions boundary makes it carry the tags
of the role's run, so a code interpreter that carries both tags of this run is
deleted whatever its name; its tags are read from AgentCore once more right
before the delete (``_own_interpreter``).

A stack is deleted only if it carries the tags too.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import replace

from labkit import guard, inventory, naming, record, runner
from labkit.runner import Aws, CommandFailedError

Say = Callable[[str], None]

_STACK_WAIT_SECONDS = 1800
_RESOURCE_WAIT_SECONDS = 900
# A resource that is being created, changed or deleted refuses a second delete
_BUSY_CODES = frozenset({"ConflictException", "ResourceInUseException", "ValidationException"})
# Created by AgentCore itself for a runtime; these carry no tags of the lab
_NAMED_AFTER_A_RUNTIME = frozenset({inventory.LOG_GROUP, inventory.WORKLOAD_IDENTITY})
# A listing of sessions is not paged by the CLI: it is asked again until it is empty
_MAX_SESSION_ROUNDS = 20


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


def _own_interpreter(aws: Aws, names: naming.Names, interpreter: inventory.Found) -> None:
    """Raise unless ``interpreter`` has this run's prefix or, read again now, the run's tags."""
    if naming.owns(interpreter.identifier, names.run_id):
        return
    try:
        tags = tags_of(aws, replace(interpreter, tags=None))
    except CommandFailedError as exc:
        raise NotOfThisRunError(
            f"refusing to touch code interpreter {interpreter.name!r}: its tags could not be "
            f"read ({exc.shown_code})"
        ) from exc
    if not names.carried_by(tags):
        raise NotOfThisRunError(
            f"refusing to touch code interpreter {interpreter.name!r}: it neither has a name of "
            f"run {names.run_id} nor carries its tags"
        )


def tags_of(aws: Aws, item: inventory.Found) -> dict[str, str]:
    """The tags of one resource, read from its service."""
    if item.tags is not None:
        return item.tags  # the listing of stacks and of secrets returns them
    if item.kind in (inventory.RUNTIME, inventory.MEMORY, inventory.INTERPRETER):
        answer = aws.run(
            "bedrock-agentcore-control", "list-tags-for-resource", "--resource-arn", item.arn
        )
        return inventory.tag_map(answer.get("tags"))
    if item.kind == inventory.REPOSITORY:
        answer = aws.run("ecr", "list-tags-for-resource", "--resource-arn", item.arn)
        return inventory.tag_map(answer.get("tags"))
    if item.kind == inventory.ROLE:
        answer = aws.run("iam", "list-role-tags", "--role-name", item.identifier)
        return inventory.tag_map(answer.get("Tags"))
    return {}


def why_not_deleted(aws: Aws, names: naming.Names, item: inventory.Found) -> str | None:
    """Why ``item`` must be left alone, or None if it is the run's to delete."""
    if not inventory.is_lab_resource(names, item):
        return "it has the prefix of this run but is not a name the lab creates"
    if item.kind in _NAMED_AFTER_A_RUNTIME:
        return None
    try:
        tags = tags_of(aws, item)
    except CommandFailedError as exc:
        if exc.not_found:
            return None  # gone since it was listed; the delete call will say so
        return f"its tags could not be read ({exc.shown_code})"
    if not names.carried_by(tags):
        return f"it does not carry the tags of run {names.run_id}"
    return None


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
            say(f"  {what} {name}: busy ({exc.shown_code}), will look again")
            return None
        say(f"  {what} {name}: FAILED, {exc.shown_code}")
        return f"could not delete {what} {name}: {exc.shown_code}"
    say(f"  {what} {name}: delete requested")
    return None


def stop_interpreter_sessions(aws: Aws, names: naming.Names, interpreter_id: str, say: Say) -> None:
    """Stop every running session of one lab code interpreter. Sessions bill while they run."""
    _own(names, interpreter_id)
    _stop_sessions(aws, interpreter_id, say)


def _stop_sessions(aws: Aws, interpreter_id: str, say: Say) -> None:
    """Stop the sessions of a code interpreter the caller has found to be the run's."""
    stopped: set[str] = set()
    for _ in range(_MAX_SESSION_ROUNDS):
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
                say(f"  sessions of {interpreter_id}: could not list, {exc.shown_code}")
            return
        sessions = [
            item["sessionId"]
            for item in answer.get("items") or []
            if isinstance(item, dict) and isinstance(item.get("sessionId"), str)
        ]
        new = [session_id for session_id in sessions if session_id and session_id not in stopped]
        if not new:
            return
        for session_id in new:
            stopped.add(session_id)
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


def delete_interpreter(
    aws: Aws, names: naming.Names, interpreter: inventory.Found, say: Say
) -> str | None:
    """Stop the sessions of one lab code interpreter and delete it, if it is the run's."""
    try:
        _own_interpreter(aws, names, interpreter)
    except NotOfThisRunError as exc:
        # Only ever for a name the run does not have: its tags decided, and now they do not
        say(f"  code interpreter {interpreter.name}: NOT deleted, {exc}")
        return f"code interpreter {interpreter.name} was not deleted: {exc}"
    reason = why_not_deleted(aws, names, interpreter)
    if reason:
        say(f"  code interpreter {interpreter.name}: NOT deleted, {reason}")
        return f"code interpreter {interpreter.name} was not deleted: {reason}"
    _stop_sessions(aws, interpreter.identifier, say)
    return _delete(
        aws,
        say,
        "code interpreter",
        interpreter.identifier,
        "bedrock-agentcore-control",
        "delete-code-interpreter",
        "--code-interpreter-id",
        interpreter.identifier,
    )


def _delete_role(aws: Aws, names: naming.Names, role_name: str, say: Say) -> str | None:
    _own(names, role_name)
    try:
        inline = aws.run_or_none("iam", "list-role-policies", "--role-name", role_name)
        attached = aws.run_or_none("iam", "list-attached-role-policies", "--role-name", role_name)
    except CommandFailedError as exc:
        return f"could not read the policies of role {role_name}: {exc.shown_code}"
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
    left_alone: dict[str, str] | None = None,
) -> list[str]:
    """Request the deletion of every found resource of the given kinds, in a safe order.

    Code interpreters go first, with their sessions; then runtimes and memories; then what
    they used. Returns the deletions that failed outright. What is not the run's to delete
    is said once, put into ``left_alone`` (identifier to reason) and never asked for.
    """
    skipped = {} if left_alone is None else left_alone
    problems: list[str] = []
    for item in found:
        if item.kind == inventory.INTERPRETER and item.kind in kinds:
            if item.identifier in skipped:
                continue
            reason = why_not_deleted(aws, names, item)
            if reason:
                skipped[item.identifier] = reason
                say(f"  code interpreter {item.name}: NOT deleted, {reason}")
                continue
            problem = delete_interpreter(aws, names, item, say)
            if problem:
                problems.append(problem)
    for kind, what, service, operation, option, extra in _DELETIONS:
        if kind not in kinds:
            continue
        for item in found:
            if item.kind != kind or item.identifier in skipped:
                continue
            # A secret is deleted by ARN; its name is what says whose it is
            _own(names, item.name if kind == inventory.SECRET else item.identifier)
            reason = why_not_deleted(aws, names, item)
            if reason:
                skipped[item.identifier] = reason
                say(f"  {what} {item.name}: NOT deleted, {reason}")
                continue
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
        say(f"  could not list code interpreters: {exc.shown_code}")
        return
    for item in interpreters:
        if not inventory.is_lab_resource(names, item):
            continue
        if item.identifier.startswith(f"{names.passrole_interpreter}-") or (
            inventory.found_by_tags(names, item)
        ):
            # What a lab role created from inside an agent, under the kit's name or another
            delete_interpreter(aws, names, item, say)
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
    what is left, and waiting would not change it. What is not the run's to
    delete is left alone and not waited for.
    """
    left_alone: dict[str, str] = {}

    def remaining() -> list[inventory.Found]:
        return [
            item
            for item in inventory.collect(aws, names).found
            if item.kind in kinds and item.identifier not in left_alone
        ]

    def gone() -> bool:
        found = remaining()
        if not found:
            return True
        if delete_found(aws, names, found, say, kinds=kinds, left_alone=left_alone):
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


def finish(aws: Aws, settings: guard.Settings, say: Say, pinned: record.RunRecord | None) -> int:
    """The inventory after a teardown, and the exit code that goes with it.

    "Nothing of this run remains" is said only for a run whose record was
    matched: without one, this command looked at the Region it was given and
    cannot know that it is the Region the run lives in.
    """
    result = inventory.collect(aws, settings.names)
    scope = f"run {settings.run_id}, Region {settings.region}, after teardown"
    say("")
    say(inventory.render(result, scope, settings.names))
    if result.clean and pinned is None:
        say("")
        say(f"No resource of run {settings.run_id} was found in Region {settings.region}.")
        say("There is no run record, so this does NOT confirm that the run is gone: IAM roles")
        say("are global, everything else of the lab lives in one Region, and this command")
        say("looked at the one Region it was given. Look in the Region the run was deployed to.")
        return guard.EXIT_UNPINNED
    if result.clean:
        record.mark(settings, record.TORN_DOWN)
        say("Nothing of this run remains.")
        say(
            f"Looked in Region {settings.region}, which the run record names as the Region of "
            "this run, and in IAM."
        )
        return guard.EXIT_OK
    if result.found and pinned is not None and not pinned.active:
        # The record said torn down; the reminder and the overdue command go by it
        record.mark(settings, record.DEPLOYED)
    say("")
    say("Something remains, or could not be checked.")
    say("Run bin/panic-teardown.sh, then bin/inventory.sh.")
    return guard.EXIT_REMAINS if result.found else guard.EXIT_FAILED


def _delete_stack(aws: Aws, names: naming.Names, say: Say) -> bool:
    """Ask for the stack of this run to be deleted, if it exists and carries the run's tags.

    Returns whether a delete was requested.
    """
    try:
        answer = aws.run_or_none("cloudformation", "describe-stacks", "--stack-name", names.stack)
    except CommandFailedError as exc:
        say(f"  could not look for the stack: {exc.shown_code}")
        return False
    stacks = [
        stack
        for stack in (answer or {}).get("Stacks") or []
        if isinstance(stack, dict) and stack.get("StackName") == names.stack
    ]
    if not stacks:
        say(f"  stack {names.stack}: does not exist")
        return False
    if not names.carried_by(inventory.tag_map(stacks[0].get("Tags"))):
        say(f"  stack {names.stack}: NOT deleted, it does not carry the tags of run {names.run_id}")
        return False
    try:
        aws.run("cloudformation", "delete-stack", "--stack-name", names.stack)
    except CommandFailedError as exc:
        say(f"  stack {names.stack}: FAILED, {exc.shown_code}")
        return False
    say(f"  stack {names.stack}: delete requested; this takes several minutes")
    return True


def _wait_for_stack(aws: Aws, names: naming.Names, say: Say) -> None:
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
        say(f"  stack {names.stack}: the delete did not complete ({exc.shown_code})")


def teardown_cloudformation(
    aws: Aws, settings: guard.Settings, say: Say, pinned: record.RunRecord | None
) -> int:
    names = settings.names
    say(f"Tearing down the CloudFormation lab of run {settings.run_id}.")
    _delete_proof_leftovers(aws, names, say)
    if _delete_stack(aws, names, say):
        _wait_for_stack(aws, names, say)
    _sweep_until_gone(aws, names, say, kinds=_OUTSIDE_ANY_STACK)
    return finish(aws, settings, say, pinned)


def teardown_terraform(
    aws: Aws, settings: guard.Settings, say: Say, pinned: record.RunRecord | None
) -> int:
    names = settings.names
    work = settings.run_dir / "terraform"
    say(f"Tearing down the Terraform lab of run {settings.run_id}.")
    _delete_proof_leftovers(aws, names, say)
    if not (work / "terraform.tfstate").is_file():
        say(f"  no Terraform state in {guard.shown_path(work)}: nothing for terraform to destroy")
        say(
            "  if this run was deployed with Terraform from another directory or machine, "
            "use bin/panic-teardown.sh"
        )
    else:
        expires = pinned.expires_utc if pinned is not None else record.stamp(record.now_utc())
        try:
            runner.run_tool(
                "terraform",
                [
                    "destroy",
                    "-input=false",
                    "-auto-approve",
                    *terraform_variables(settings, "v1", expires),
                    "-no-color",
                ],
                cwd=work,
                show=say,
            )
        except CommandFailedError as exc:
            say(f"  terraform destroy failed: {exc}")
    _sweep_until_gone(aws, names, say, kinds=_OUTSIDE_ANY_STACK)
    return finish(aws, settings, say, pinned)


def panic(aws: Aws, settings: guard.Settings, say: Say, pinned: record.RunRecord | None) -> int:
    """Delete everything of this run that is the lab's by name and by tag.

    Needs no template and no Terraform state.
    """
    names = settings.names
    say(
        f"Panic teardown of run {settings.run_id} in Region {settings.region}: deleting what "
        "has a name the lab creates and carries the tags of this run."
    )
    stack_requested = _delete_stack(aws, names, say)
    _sweep_until_gone(aws, names, say, kinds=_EVERYTHING)
    if stack_requested:
        _wait_for_stack(aws, names, say)
    state = settings.run_dir / "terraform" / "terraform.tfstate"
    if state.is_file():
        say(
            f"  note: {guard.shown_path(state)} now describes resources that are gone; "
            "delete that directory"
        )
    return finish(aws, settings, say, pinned)


def terraform_variables(settings: guard.Settings, image_tag: str, expires_utc: str) -> list[str]:
    return [
        "-var",
        f"aws_profile={settings.profile}",
        "-var",
        f"aws_region={settings.region}",
        "-var",
        f"run_id={settings.run_id}",
        "-var",
        f"image_tag={image_tag}",
        "-var",
        f"expires_utc={expires_utc}",
    ]

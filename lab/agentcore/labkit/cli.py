"""The command line of the lab scripts.

Every wrapper in ``bin/`` and ``proofs/`` starts ``labctl.py`` with one fixed
command name and passes its own arguments on. The commands and what they need:

==========================  ========  ==========================================
command                     changes   extra options
==========================  ========  ==========================================
deploy-cloudformation       yes       --stack, --image-tag, --expires-in-hours,
deploy-terraform            yes         --without-memory (CloudFormation only), and
                                        the flag for an account that is not empty
teardown-cloudformation     yes       --no-run-record
teardown-terraform          yes       --no-run-record
panic-teardown              yes       --no-run-record
prove-<name> (seven)        yes       --stack, --entry
inventory                   no        --all-runs
record-collector            no
overdue                     no        takes --out-dir only and asks AWS nothing
==========================  ========  ==========================================

A command that changes anything refuses to start without the acknowledgment
flag. Every command but ``overdue`` needs ``--profile``, ``--region`` and
``--run-id``; none of them has a default. See ``guard``.

Every command but ``overdue`` is held to the record of its run (``record``):
the Region on the command line and the account of the caller must be the ones
the run was deployed to. Every command says, loudly, which recorded runs are
past the time they were to be torn down by.
"""

from __future__ import annotations

import argparse
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from labkit import (
    collector,
    deploy,
    guard,
    inventory,
    naming,
    proofs,
    record,
    runner,
    scrub,
    teardown,
)
from labkit.runner import Aws

_DEPLOYS: Final = {
    "deploy-cloudformation": deploy.deploy_cloudformation,
    "deploy-terraform": deploy.deploy_terraform,
}
_TEARDOWNS: Final = {
    "teardown-cloudformation": teardown.teardown_cloudformation,
    "teardown-terraform": teardown.teardown_terraform,
    "panic-teardown": teardown.panic,
}
_READ_ONLY: Final = ("inventory", "record-collector")
_LOCAL: Final = ("overdue",)
"""Commands that read the run records on this machine and start no other program."""
_PROVE_PREFIX: Final = "prove-"

COMMANDS: Final = (
    *_DEPLOYS,
    *_TEARDOWNS,
    *(f"{_PROVE_PREFIX}{name}" for name in proofs.PROOF_NAMES),
    *_READ_ONLY,
    *_LOCAL,
)
MUTATING_COMMANDS: Final = tuple(
    command for command in COMMANDS if command not in (*_READ_ONLY, *_LOCAL)
)

NO_RECORD_FLAG: Final = "--no-run-record"

_DESCRIPTIONS: Final = {
    "deploy-cloudformation": "Deploy one lab stack with CloudFormation. Prints the plan and the "
    "cost and waits for the run id to be typed.",
    "deploy-terraform": "Deploy one lab stack with Terraform. Prints the plan and the cost and "
    "waits for the run id to be typed.",
    "teardown-cloudformation": "Delete the CloudFormation stack of a run and what it left "
    "behind, then list what remains.",
    "teardown-terraform": "Destroy the Terraform-managed lab of a run and what it left behind, "
    "then list what remains.",
    "panic-teardown": "Delete everything of a run that has a name the lab creates and carries "
    "the tags of the run, without a template or Terraform state, then list what remains.",
    "inventory": "List every lab resource of a run. Exits 0 only when nothing remains, every "
    "place could be looked at and the run record was matched; 3 when something remains; 5 "
    "when nothing was found but there is no run record.",
    "record-collector": "Record read-only API answers about the deployed lab, scrubbed, for "
    "the collector tests.",
    "overdue": "List every run this machine has a record of that is not recorded as torn "
    "down, and say which are past their time. Asks AWS nothing. Exits 3 if there is one.",
}


def _teardown_aws(settings: guard.Settings) -> tuple[Aws, guard.Caller]:
    runner.require_tool("aws")
    aws = Aws(settings.profile, settings.region, allow_changes=True)
    caller = guard.identify(aws.run("sts", "get-caller-identity"))
    guard.refuse_root(caller)
    return aws, caller


def _teardown_record(
    settings: guard.Settings, caller: guard.Caller, without_record: bool
) -> record.RunRecord | None:
    """The record a teardown is held to, or None when the operator says there is none."""
    try:
        pinned = record.pin(settings, caller)
    except guard.Refusal:
        if without_record and not record.readable(settings):
            return None  # a record that cannot be read is no record, if the operator says so
        raise
    if pinned is not None and without_record:
        raise guard.Refusal(
            f"{NO_RECORD_FLAG} was given, but run {settings.run_id} has a run record under "
            f"{guard.shown_path(settings.out_dir)}. Leave the flag out."
        )
    if pinned is None and not without_record:
        raise guard.Refusal(
            f"there is no run record for run {settings.run_id} under "
            f"{guard.shown_path(settings.out_dir)}, so this script cannot tell which Region "
            "and account the run was deployed to. Nothing was done. If the record is lost, "
            f"pass {NO_RECORD_FLAG}: the teardown then acts in Region {settings.region} of "
            "this account only, and does not confirm that nothing of the run is left elsewhere."
        )
    return pinned


def _back_to_deployed(
    settings: guard.Settings, pinned: record.RunRecord | None, say: teardown.Say
) -> None:
    """A record that says torn down while something of the run exists is set right."""
    if pinned is not None and not pinned.active:
        record.mark(settings, record.DEPLOYED)
        say(
            f"The run record said that run {settings.run_id} was torn down, but something of "
            "it exists: the record says deployed again."
        )


def _inventory(settings: guard.Settings, all_runs: bool) -> int:
    runner.require_tool("aws")
    aws = Aws(settings.profile, settings.region, allow_changes=False)
    # The root user may list, as before; what matters here is which account answers
    caller = guard.identify(aws.run("sts", "get-caller-identity"))
    if all_runs:
        return _inventory_of_every_run(aws, settings, caller)
    pinned = record.pin(settings, caller)
    result = inventory.collect(aws, settings.names)
    scope = f"run {settings.run_id}, Region {settings.region}"
    guard.say(inventory.render(result, scope, settings.names))
    if result.found:
        _back_to_deployed(settings, pinned, guard.say)
        return guard.EXIT_REMAINS
    if result.problems:
        return guard.EXIT_FAILED
    if pinned is None:
        guard.say(
            f"There is no run record for run {settings.run_id}, so this looked at Region "
            f"{settings.region} of this account only. It does not confirm that the run is not "
            "deployed elsewhere."
        )
        return guard.EXIT_UNPINNED
    record.mark(settings, record.TORN_DOWN)
    guard.say(
        f"Region {settings.region} is the Region the run record names, and the account is the "
        "recorded one: nothing of this run remains."
    )
    return guard.EXIT_OK


def _inventory_of_every_run(aws: Aws, settings: guard.Settings, caller: guard.Caller) -> int:
    result = inventory.collect(aws, None)
    guard.say(inventory.render(result, f"every run, Region {settings.region}"))
    # A run that is recorded for another Region or account is not covered by this listing
    entries, _ = record.all_records(settings.out_dir)
    elsewhere = [
        entry
        for entry in entries
        if entry.active
        and (entry.region != settings.region or not entry.is_account(caller.account))
    ]
    for entry in elsewhere:
        guard.say(
            f"  NOT COVERED: {record.describe(entry)}; this listing is of Region "
            f"{settings.region} and of the account of this profile"
        )
    if result.found:
        return guard.EXIT_REMAINS
    if result.problems:
        return guard.EXIT_FAILED
    return guard.EXIT_UNPINNED if elsewhere else guard.EXIT_OK


def _overdue(argv: Sequence[str]) -> int:
    arguments = build_parser("overdue").parse_args(list(argv))
    out_dir = guard.check_out_dir(arguments.out_dir)
    guard.show_as_is((guard.shown_path(out_dir), *record.run_ids(out_dir)))
    return record.overdue(out_dir, guard.say)


def build_parser(command: str) -> argparse.ArgumentParser:
    """The argument parser of one command: what the scripts accept, and nothing is run."""
    if command in _LOCAL:
        return guard.local_parser(command, _DESCRIPTIONS[command])
    mutating = command in MUTATING_COMMANDS
    if command.startswith(_PROVE_PREFIX):
        proof = proofs.proof_named(command[len(_PROVE_PREFIX) :])
        description = f"Proof {proof.name} ({proof.capability}). {proof.shows}"
    else:
        description = _DESCRIPTIONS[command]
    built = guard.parser(command, description, mutating=mutating)
    if command in _DEPLOYS or command.startswith(_PROVE_PREFIX):
        built.add_argument(
            "--stack",
            metavar="VARIANT",
            help="vulnerable or fixed; required. A proof checks it against what is deployed.",
        )
    if command in _DEPLOYS:
        built.add_argument(
            "--image-tag", metavar="TAG", default="v1", help="tag of the proof agent image"
        )
        built.add_argument(
            "--expires-in-hours",
            metavar="HOURS",
            default=str(record.DEFAULT_EXPIRY_HOURS),
            help="when this run is to be torn down by, counted from its first deploy: 1 to "
            f"{record.MAX_EXPIRY_HOURS} hours (default: {record.DEFAULT_EXPIRY_HOURS}). After "
            "that every lab script says that the run is overdue.",
        )
        built.add_argument(
            record.WITHOUT_MEMORY_FLAG,
            dest="without_memory",
            action="store_true",
            help="deploy no AgentCore Memory, for an account whose Memory quotas are still "
            "zero. The run keeps this choice in its record: a deploy that contradicts it is "
            "refused, so the fixed stack of such a run takes the flag again, and the proofs "
            "read it from there, so the two memory proofs are then not run. CloudFormation "
            "only.",
        )
        built.add_argument(
            deploy.NOT_EMPTY_FLAG,
            dest="not_empty",
            action="store_true",
            help="deploy although this account and Region hold AgentCore runtimes, memories, "
            "code interpreters or ECR repositories that are not the lab's. Read the warning "
            "the script prints first.",
        )
    if command in _TEARDOWNS:
        built.add_argument(
            NO_RECORD_FLAG,
            dest="no_run_record",
            action="store_true",
            help="tear down although this machine has no record of the run. The teardown then "
            "acts in the Region given only and never reports that nothing remains.",
        )
    if command.startswith(_PROVE_PREFIX):
        built.add_argument(
            "--entry",
            metavar="AGENT",
            default="both",
            help="which agent is the injected one: agent_a, agent_b or both (default: both)",
        )
    if command == "inventory":
        built.add_argument(
            "--all-runs",
            action="store_true",
            help="list the lab resources of every run id in this Region, not only of --run-id",
        )
    return built


def _run(command: str, argv: Sequence[str]) -> int:
    if command in _LOCAL:
        return _overdue(argv)
    arguments, settings = guard.parse(build_parser(command), argv)
    # The ids of the runs this machine has records of are the lab's own names
    guard.show_as_is((*settings.known_texts(), *record.run_ids(settings.out_dir)))
    record.remind(settings.out_dir, guard.complain)

    if command in _DEPLOYS:
        variant = deploy.check_variant(arguments.stack)
        image_tag = deploy.check_image_tag(arguments.image_tag)
        hours = record.expiry_hours(arguments.expires_in_hours)
        return _DEPLOYS[command](
            settings,
            variant,
            image_tag,
            hours=hours,
            not_empty=bool(arguments.not_empty),
            memory=not arguments.without_memory,
        )
    if command in _TEARDOWNS:
        if command == "teardown-terraform":
            runner.require_tool("terraform")
        aws, caller = _teardown_aws(settings)
        pinned = _teardown_record(settings, caller, bool(arguments.no_run_record))
        return _TEARDOWNS[command](aws, settings, guard.say, pinned)
    if command.startswith(_PROVE_PREFIX):
        variant = deploy.check_variant(arguments.stack)
        if arguments.entry == "both":
            entries: tuple[str, ...] = naming.AGENTS
        elif arguments.entry in naming.AGENTS:
            entries = (arguments.entry,)
        else:
            raise guard.Refusal("--entry must be agent_a, agent_b or both")
        return proofs.prove(settings, command[len(_PROVE_PREFIX) :], variant, entries)
    if command == "record-collector":
        runner.require_tool("aws")
        return collector.record(settings)
    return _inventory(settings, bool(arguments.all_runs))


_FORESEEN: Final = (
    runner.ToolMissingError,
    runner.CommandFailedError,
    runner.OperationNotAllowedError,
    scrub.ScrubError,
    teardown.NotOfThisRunError,
)


def _where(exc: BaseException) -> str:
    """The file and line an error came from: enough to find it, and nothing of its data."""
    frames = traceback.extract_tb(exc.__traceback__)
    if not frames:
        return ""
    return f" at {Path(frames[-1].filename).name} line {frames[-1].lineno}"


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command. Whatever happens, nothing reaches the terminal unscrubbed.

    An error nobody foresaw is caught here too: Python's own traceback would
    print the text of the error as it is, and that text can hold what AWS
    answered.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    command = arguments[0] if arguments else ""
    try:
        if command not in COMMANDS:
            raise guard.Refusal(
                "start the lab through the scripts in bin/ and proofs/; see RUNBOOK.md"
            )
        return _run(command, arguments[1:])
    except guard.Refusal as exc:
        guard.complain(f"REFUSED: {exc}")
        return guard.EXIT_REFUSED
    except KeyboardInterrupt:
        guard.complain(
            "\nInterrupted. Resources of this run may exist and cost money: run "
            "bin/inventory.sh, then bin/panic-teardown.sh."
        )
        return 130
    except Exception as exc:  # noqa: BLE001 - see the docstring
        if isinstance(exc, _FORESEEN):
            guard.complain(f"FAILED: {exc}")
        else:
            guard.complain(
                "FAILED: an error the script did not foresee, "
                f"{type(exc).__name__}{_where(exc)}: {exc}"
            )
        if command in MUTATING_COMMANDS:
            guard.complain(
                "If this script had started to change anything, resources may exist and cost "
                "money: run bin/inventory.sh, then bin/panic-teardown.sh."
            )
        return guard.EXIT_FAILED

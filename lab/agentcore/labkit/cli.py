"""The command line of the lab scripts.

Every wrapper in ``bin/`` and ``proofs/`` starts ``labctl.py`` with one fixed
command name and passes its own arguments on. The commands and what they need:

==========================  ========  =====================================
command                     changes   extra options
==========================  ========  =====================================
deploy-cloudformation       yes       --stack, --image-tag
deploy-terraform            yes       --stack, --image-tag
teardown-cloudformation     yes
teardown-terraform          yes
panic-teardown              yes
prove-<name> (seven)        yes       --stack, --entry
inventory                   no        --all-runs
record-collector            no
==========================  ========  =====================================

A command that changes anything refuses to start without the acknowledgment
flag. Every command needs ``--profile``, ``--region`` and ``--run-id``; none of
them has a default. See ``guard``.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence
from typing import Final

from labkit import collector, deploy, guard, inventory, naming, proofs, runner, scrub, teardown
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
_PROVE_PREFIX: Final = "prove-"

COMMANDS: Final = (
    *_DEPLOYS,
    *_TEARDOWNS,
    *(f"{_PROVE_PREFIX}{name}" for name in proofs.PROOF_NAMES),
    *_READ_ONLY,
)
MUTATING_COMMANDS: Final = tuple(command for command in COMMANDS if command not in _READ_ONLY)

_DESCRIPTIONS: Final = {
    "deploy-cloudformation": "Deploy one lab stack with CloudFormation. Prints the plan and the "
    "cost and waits for a typed confirmation.",
    "deploy-terraform": "Deploy one lab stack with Terraform. Prints the plan and the cost and "
    "waits for a typed confirmation.",
    "teardown-cloudformation": "Delete the CloudFormation stack of a run and what it left "
    "behind, then list what remains.",
    "teardown-terraform": "Destroy the Terraform-managed lab of a run and what it left behind, "
    "then list what remains.",
    "panic-teardown": "Delete everything of a run by name and tag, without a template or "
    "Terraform state, then list what remains.",
    "inventory": "List every lab resource of a run. Exits 0 only when nothing remains and "
    "every place could be looked at; 3 when something remains.",
    "record-collector": "Record read-only API answers about the deployed lab, scrubbed, for "
    "the collector tests.",
}


def _teardown_aws(settings: guard.Settings) -> Aws:
    runner.require_tool("aws")
    aws = Aws(settings.profile, settings.region, allow_changes=True)
    guard.refuse_root(guard.caller_from_answer(aws.run("sts", "get-caller-identity")))
    return aws


def _run(command: str, argv: Sequence[str]) -> int:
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
            help="list the lab resources of every run id, not only of --run-id",
        )
    arguments, settings = guard.parse(built, argv)

    if command in _DEPLOYS:
        variant = deploy.check_variant(arguments.stack)
        image_tag = deploy.check_image_tag(arguments.image_tag)
        return _DEPLOYS[command](settings, variant, image_tag)
    if command in _TEARDOWNS:
        if command == "teardown-terraform":
            runner.require_tool("terraform")
        return _TEARDOWNS[command](_teardown_aws(settings), settings, guard.say)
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

    runner.require_tool("aws")
    aws = Aws(settings.profile, settings.region, allow_changes=False)
    names = None if arguments.all_runs else settings.names
    scope = "every run" if arguments.all_runs else f"run {settings.run_id}"
    result = inventory.collect(aws, names)
    guard.say(inventory.render(result, scope))
    if result.found:
        return guard.EXIT_REMAINS
    return guard.EXIT_FAILED if result.problems else guard.EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        if not arguments or arguments[0] not in COMMANDS:
            raise guard.Refusal(
                "start the lab through the scripts in bin/ and proofs/; see RUNBOOK.md"
            )
        return _run(arguments[0], arguments[1:])
    except guard.Refusal as exc:
        sys.stderr.write(f"REFUSED: {exc}\n")
        return guard.EXIT_REFUSED
    except (
        runner.ToolMissingError,
        runner.CommandFailedError,
        runner.OperationNotAllowedError,
        scrub.ScrubError,
        teardown.NotOfThisRunError,
    ) as exc:
        sys.stderr.write(f"FAILED: {exc}\n")
        if arguments and arguments[0] in MUTATING_COMMANDS:
            sys.stderr.write(
                "If this script had started to change anything, resources may exist and cost "
                "money: run bin/inventory.sh, then bin/panic-teardown.sh.\n"
            )
        return guard.EXIT_FAILED
    except KeyboardInterrupt:
        sys.stderr.write(
            "\nInterrupted. Resources of this run may exist and cost money: run "
            "bin/inventory.sh, then bin/panic-teardown.sh.\n"
        )
        return 130

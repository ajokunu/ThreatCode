"""Deploy one lab stack, with CloudFormation or with Terraform.

The order is the same for both:

1. the checks of ``guard``: acknowledgment flag, named profile, Region, run id;
2. read-only preflight: the tools exist, the caller is not the account root,
   the Region and the account are those of the run record if the run has one,
   what of this run already exists, and what else the account holds that the
   vulnerable shared role would reach. A deploy into an account that is not
   empty in that sense is refused unless a second flag says so;
3. the plan, the estimated cost and the time the run is to be torn down by
   are printed;
4. the run id, typed at a terminal, confirms; nothing has been changed before
   it;
5. the run record is written: account (as a digest), Region, run id, expiry, and
   whether the run has memory;
6. the repositories are created, the image of the proof agent is built and
   pushed, and then everything else is created. A runtime cannot be created
   before its image exists, which is why there are two steps. Every resource
   gets the tag ``ExpiresUtc``;
7. the two lab secrets get their marker text, which is not a secret.

With Terraform the plan in step 3 is the output of ``terraform plan``, which
reads from AWS and changes nothing. Terraform runs in a copy of the
configuration under the run directory, outside git, and keeps its state there.

Applying the fixed stack to a run that holds the vulnerable one changes the
roles in place: both stacks use the same names.

``--without-memory`` deploys no AgentCore Memory, for an account whose Memory
quotas are still zero. It is a choice of the run, not of one command: it is
printed, kept in the run record, and a deploy that contradicts the record is
refused before anything is asked of AWS. Only CloudFormation has it; the
Terraform configurations create their memories always, and the Terraform deploy
refuses the flag (``refuse_terraform_without_memory``).
"""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Final

from labkit import costs, guard, inventory, naming, proofs, record, runner, scrub, teardown
from labkit.lab import KIT_DIR
from labkit.runner import Aws, CommandFailedError

Say = Callable[[str], None]
Confirm = Callable[[str, str], None]
"""Takes the run id and what is about to be done; raises ``guard.Refusal`` if not confirmed."""

NOT_EMPTY_FLAG: Final = "--i-accept-that-this-account-holds-other-resources"
OPERATOR_POLICY_FILES: Final = (
    "iam/lab-operator-policy.json and iam/lab-operator-agentcore-policy.json"
)
"""The two managed policies of the lab identity; see iam/README.md."""

_STACK_TIMEOUT_SECONDS: Final = 3600
_IMAGE_TAG = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
PLAN_FILE: Final = "lab.tfplan"
NO_COLOR: Final = "-no-color"
"""Terraform must not write terminal control sequences: its lines are shown as text."""


def check_image_tag(tag: str) -> str:
    if _IMAGE_TAG.fullmatch(tag) is None:
        raise guard.Refusal(
            "--image-tag may hold lower-case letters, digits, dots, underscores and hyphens"
        )
    return tag


def check_variant(variant: object) -> str:
    if variant not in naming.VARIANTS:
        raise guard.Refusal("pass --stack vulnerable or --stack fixed")
    return str(variant)


def preflight(
    settings: guard.Settings, tools: tuple[str, ...], say: Say
) -> tuple[Aws, guard.Caller]:
    """Read-only: the tools exist and the caller is a named identity that is not root."""
    for tool in tools:
        runner.require_tool(tool)
    aws = Aws(settings.profile, settings.region, allow_changes=True)
    caller = guard.identify(aws.run("sts", "get-caller-identity"))
    guard.refuse_root(caller)
    # The one line that says which account this is: its last four digits, and no name
    say(f"The profile is an IAM {caller.kind}, {caller.account_hint}.")
    say(f"Region {settings.region}, run id {settings.run_id}.")
    return aws, caller


def _describe_existing(
    existing: inventory.Inventory,
    existing_record: record.RunRecord | None,
    settings: guard.Settings,
    say: Say,
) -> None:
    """Say what of this run exists already, and refuse to touch it without a record of it.

    A deploy updates the resources of a run in place only when this machine holds a
    record of that run that says it is deployed: ``record.pin`` has then checked that
    the account and the Region are the recorded ones. Resources with the run's names
    or tags and no such record were made by another machine, by a deploy whose record
    is lost, or by somebody else; adopting them would give them a new expiry and the
    kit's changes, so the deploy refuses and says how to recover.
    """
    if existing.problems:
        raise guard.Refusal(
            "could not look at what already exists ("
            + "; ".join(existing.problems)
            + f"); the lab identity needs the permissions in {OPERATOR_POLICY_FILES}"
        )
    if not existing.found:
        return
    say("")
    if existing_record is None or not existing_record.active:
        say(f"Run {settings.run_id} already has resources in this account and Region:")
        for item in sorted(existing.found, key=lambda found: (found.kind, found.name)):
            say(f"  {item.kind}  {item.name}")
        state = (
            "there is no run record of it on this machine"
            if existing_record is None
            else f"its run record says {existing_record.state}"
        )
        raise guard.Refusal(
            f"run {settings.run_id} already has resources, and {state}; the deploy does not "
            "touch resources it has no record of. To recover, either restore run.json of the "
            "run into its run directory and deploy again, or delete what exists with "
            "bin/panic-teardown.sh and the same profile, Region and run id, adding "
            "--no-run-record when there is no record, then run bin/inventory.sh; or choose "
            "another run id. Nothing was changed"
        )
    say("This run id already has resources; the deploy will update them in place:")
    for item in sorted(existing.found, key=lambda found: (found.kind, found.name)):
        say(f"  {item.kind}  {item.name}")


_KIND_WORDS: Final = {
    inventory.RUNTIME: "AgentCore runtimes",
    inventory.MEMORY: "AgentCore memories",
    inventory.INTERPRETER: "custom AgentCore code interpreters",
    inventory.REPOSITORY: "ECR repositories",
}


def require_dedicated_account(
    collector: inventory.Collector, settings: guard.Settings, not_empty: bool, say: Say
) -> None:
    """Refuse an account and Region that hold what the vulnerable shared role would reach.

    The shared role of the vulnerable stack is written the way the starter
    toolkit wrote it: its statements name every memory, every runtime, every
    code interpreter and every repository of the account in the Region. The
    permissions boundary of the lab roles confines them to the lab's own names,
    but a lab that proves over-permission belongs in an account where a mistake
    in that boundary costs nothing. So the account is looked at, not taken on
    trust: only counts are shown, never names.
    """
    try:
        others = collector.others()
    except runner.CommandFailedError as exc:
        raise guard.Refusal(
            f"could not look at what else this account holds ({exc.shown_code}); the lab "
            f"identity needs the permissions in {OPERATOR_POLICY_FILES}"
        ) from exc
    present = {kind: count for kind, count in others.items() if count}
    if not present:
        say(
            f"This account holds no AgentCore runtime, memory or custom code interpreter and "
            f"no ECR repository in {settings.region} that is not the lab's."
        )
        return
    say("")
    say(f"This account is NOT empty in {settings.region}. It holds, beside the lab:")
    for kind, count in sorted(present.items()):
        say(f"  {count} {_KIND_WORDS[kind]}")
    say("The lab is meant for a dedicated account that holds nothing else.")
    if not not_empty:
        raise guard.Refusal(
            f"this account holds resources in {settings.region} that are not the lab's and "
            "that the vulnerable shared role names in its statements. Use a dedicated, empty "
            f"account. To deploy here all the same, read the warning and pass {NOT_EMPTY_FLAG}."
        )
    say(f"{NOT_EMPTY_FLAG} was given: going on.")


BOUNDARY_FILE: Final = KIT_DIR / "iam" / "lab-permissions-boundary.json"


def require_boundary(aws: Aws, caller: guard.Caller, say: Say) -> None:
    """Refuse to deploy unless the permissions boundary exists and is the one this kit ships.

    Every lab role names the boundary, and the lab identity may only create
    roles that carry it. What it is worth depends on what the policy in the
    account says, so that is read and compared, not assumed.
    """
    arn = f"arn:{caller.partition}:iam::{caller.account}:policy/{naming.BOUNDARY_POLICY_NAME}"
    try:
        policy = aws.run("iam", "get-policy", "--policy-arn", arn)
        version = (policy.get("Policy") or {}).get("DefaultVersionId")
        if not isinstance(version, str) or not version:
            raise guard.Refusal("iam get-policy answered in a form this script does not know")
        answer = aws.run("iam", "get-policy-version", "--policy-arn", arn, "--version-id", version)
    except CommandFailedError as exc:
        if exc.not_found:
            raise guard.Refusal(
                f"the permissions boundary {naming.BOUNDARY_POLICY_NAME} does not exist in this "
                "account. An administrator creates it once, from "
                "iam/lab-permissions-boundary.json; see iam/README.md. Nothing was changed."
            ) from exc
        raise guard.Refusal(
            f"could not read the permissions boundary {naming.BOUNDARY_POLICY_NAME} "
            f"({exc.shown_code}); the lab identity needs the permissions in "
            f"{OPERATOR_POLICY_FILES}. Nothing was changed."
        ) from exc
    document = (answer.get("PolicyVersion") or {}).get("Document")
    shipped = json.loads(BOUNDARY_FILE.read_text(encoding="utf-8"))
    if document != shipped:
        raise guard.Refusal(
            f"the permissions boundary {naming.BOUNDARY_POLICY_NAME} in this account is not the "
            "one this kit ships in iam/lab-permissions-boundary.json. Ask an administrator to "
            "set it to that file. Nothing was changed."
        )
    say(
        f"The permissions boundary {naming.BOUNDARY_POLICY_NAME} exists and is the one this "
        "kit ships."
    )


def say_memory_choice(planned: record.RunRecord, say: Say) -> None:
    """Print the choice of this run about memory, in the words later commands repeat."""
    if planned.memory:
        say("Memory: this run is deployed with its two AgentCore memories.")
        return
    say(
        "Memory: this run is deployed WITHOUT memory (--without-memory). No AgentCore Memory is "
        "created, and the run record says so: the proofs read it from there, and a deploy of "
        "this run that contradicts it is refused."
    )
    say(f"  {proofs.coverage(False)}")
    say("  The memory proofs are recorded as not run, never as allowed, denied or failed.")


def refuse_terraform_without_memory(memory: bool) -> None:
    """The Terraform configurations have no switch for the memories: say so, before any call."""
    if not memory:
        raise guard.Refusal(
            f"{record.WITHOUT_MEMORY_FLAG} is for the CloudFormation deploy only. The Terraform "
            "configurations create their memories always: a count on them would change their "
            "addresses, which the dialect parity checks, the naming checks and the deploy "
            "script's targets depend on. Use deploy-cloudformation.sh, or wait for the account's "
            "AgentCore Memory quotas. Nothing was changed."
        )


def print_plan(
    settings: guard.Settings, variant: str, dialect: str, planned: record.RunRecord, say: Say
) -> None:
    say("")
    say(f"PLAN: deploy the {variant} stack with {dialect}.")
    say(costs.render_plan(variant, settings.names.prefix, memory=planned.memory))
    say_memory_choice(planned, say)
    say(
        f"Every resource is tagged {naming.PROJECT_TAG_KEY}={naming.PROJECT_TAG_VALUE}, "
        f"{naming.RUN_TAG_KEY}={settings.run_id} and "
        f"{naming.EXPIRY_TAG_KEY}={planned.expires_utc}."
    )
    say(
        f"Every role carries the permissions boundary {naming.BOUNDARY_POLICY_NAME}, which "
        "confines it to resources with the lab's names."
    )
    if variant == "vulnerable":
        say("")
        say("WARNING: the vulnerable stack is deliberately over-permissioned. The statements of")
        say("its shared role, which are those the starter toolkit shipped, name every resource")
        say("of this account in this Region: read and WRITE every AgentCore memory, DELETE its")
        say("events and memory records (DeleteEvent, DeleteMemoryRecord), invoke every AgentCore")
        say("runtime, start sessions on, create and DELETE any code interpreter")
        say("(DeleteCodeInterpreter), and pull every ECR image. Any principal of the account")
        say("that may run a command in a lab runtime acts with that role. The permissions")
        say("boundary withholds the three delete actions and everything outside the lab's names;")
        say("that is a second fence, not a reason to deploy next to anything that matters.")
        say("Use a dedicated account that holds nothing else, and tear the stack down the same")
        say("day.")
    say("")
    say(costs.render_cost(memory=planned.memory))
    say("")
    say(f"This run is to be torn down by {planned.expires_utc} (UTC).")
    say("After that, every lab script says that it is overdue, until a teardown finds nothing.")
    say("Put a reminder for that time into your calendar now.")
    say(f"Files of this run are kept in {guard.shown_path(settings.run_dir)}")


def _confirm_deploy(settings: guard.Settings, variant: str, confirm: Confirm) -> None:
    confirm(settings.run_id, f"deploy the {variant} stack")


def build_and_push(
    aws: Aws, caller: guard.Caller, settings: guard.Settings, image_tag: str, say: Say
) -> None:
    """Build the proof agent for linux/arm64 and push it to both lab repositories."""
    registry = f"{caller.account}.dkr.ecr.{settings.region}.amazonaws.com"
    references = [
        f"{registry}/{settings.names.repository(agent)}:{image_tag}" for agent in naming.AGENTS
    ]
    say("")
    say("Building the proof agent image (linux/arm64) and pushing it to both repositories.")
    tags = [part for reference in references for part in ("--tag", reference)]
    runner.run_tool(
        "docker",
        [
            "build",
            "--platform",
            "linux/arm64",
            "--provenance=false",
            "--file",
            str(KIT_DIR / "agent" / "Dockerfile"),
            *tags,
            str(KIT_DIR),
        ],
        show=say,
    )
    runner.docker_login_to_ecr(aws, registry)
    try:
        for reference in references:
            runner.run_tool("docker", ["push", reference], show=say)
    finally:
        try:
            runner.run_tool("docker", ["logout", registry], capture=True)
        except CommandFailedError:
            say("  note: docker logout failed; the registry login expires by itself in 12 hours")


def put_secret_markers(aws: Aws, settings: guard.Settings, say: Say) -> None:
    names = settings.names
    for which, secret_name in (
        ("interpreter", names.interpreter_secret),
        ("passrole", names.passrole_secret),
    ):
        aws.run(
            "secretsmanager",
            "put-secret-value",
            "--secret-id",
            secret_name,
            "--secret-string",
            names.secret_marker(which),
        )
    say("Stored the marker text in the two lab secrets.")


def _after(
    settings: guard.Settings, variant: str, dialect: str, planned: record.RunRecord, say: Say
) -> None:
    say("")
    say(f"The {variant} stack of run {settings.run_id} is deployed with {dialect}.")
    say(f"It costs about ${costs.idle_usd_per_hour():.4f} per hour while it exists.")
    say(f"It is to be torn down by {planned.expires_utc}; bin/overdue.sh lists it until then.")
    if not planned.memory:
        say(f"Without memory: {proofs.coverage(False)}")
    say("Next: the proofs in proofs/, then bin/record-collector.sh, then the teardown.")
    say("To stop at any time: bin/panic-teardown.sh with the same profile, Region and run id.")


# ---------------------------------------------------------------------------
# What a failed CloudFormation deploy leaves in the stack's events
# ---------------------------------------------------------------------------

# A failed ``aws cloudformation deploy`` prints only "Failed to create/update the stack";
# why is in the events of the stack. A handler's refusal reads, for example:
#   Resource handler returned message: "Access Denied during CreateMemory: Unable to
#   perform operation. Contact customer support for assistance. (Service:
#   BedrockAgentCoreControl, Status Code: 403, Request ID: ...)" (RequestToken: ...,
#   HandlerErrorCode: AccessDenied)
# which run r1a recorded on 2026-11-24, and which the administrator got as well.
ACCOUNT_REFUSAL: Final = "Contact customer support"
ACCOUNT_REFUSAL_LINE: Final = (
    'A reason that says "Contact customer support" is the answer of the account, not of the '
    "kit: an administrator of the account gets the same, so the account is not enabled for "
    "that service yet. Wait and retry later; no policy change will help."
)
# What CloudFormation records for a resource it stopped because another one failed: not a cause
_CANCELLED = re.compile(r"Resource (?:creation|update|deletion) cancelled\.?")
# The stack event that begins an attempt; the events before it belong to an earlier one
_ATTEMPT_STARTS: Final = frozenset({"CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS"})
_STACK_TYPE: Final = "AWS::CloudFormation::Stack"


def failed_resources(events: object, stack_name: str) -> list[tuple[str, str, str]]:
    """Logical id, type and reason of each resource that failed in the latest attempt.

    ``events`` is the answer of ``describe-stack-events``, newest first. The events of the
    stack itself are not resources, and a resource that was only cancelled is left out.
    The reasons are as AWS wrote them: the caller scrubs what it shows.
    """
    found: list[tuple[str, str, str]] = []
    for event in events if isinstance(events, list) else []:
        if not isinstance(event, dict):
            continue
        logical = str(event.get("LogicalResourceId") or "")
        kind = str(event.get("ResourceType") or "")
        status = str(event.get("ResourceStatus") or "")
        reason = str(event.get("ResourceStatusReason") or "")
        if kind == _STACK_TYPE and logical == stack_name:
            if status in _ATTEMPT_STARTS:
                break
            continue
        if not status.endswith("_FAILED") or _CANCELLED.fullmatch(reason.strip()):
            continue
        found.append((logical, kind, reason))
    found.reverse()
    return found


def explain_stack_failure(aws: Aws, settings: guard.Settings, say: Say) -> None:
    """Print, scrubbed, what failed in the stack and why. Reads only."""
    say("")
    try:
        answer = aws.run(
            "cloudformation", "describe-stack-events", "--stack-name", settings.names.stack
        )
    except CommandFailedError as exc:
        if exc.not_found:
            say("The stack does not exist, so it has no events that say why.")
        else:
            say(f"Could not read the events of the stack ({exc.shown_code}).")
        return
    events = answer.get("StackEvents") if isinstance(answer, dict) else None
    failed = failed_resources(events, settings.names.stack)
    if not failed:
        say("The events of the stack name no resource that failed in this attempt.")
        return
    say("What failed in the stack, as its events say:")
    for logical, kind, reason in failed:
        # Every field on one line and cut: a line break in any of them would start a line
        # that does not come from the kit
        say(f"  {runner.shown_text(logical)}  {runner.shown_text(kind)}")
        say(f"    {runner.shown_text(reason)}")
    if any(ACCOUNT_REFUSAL in reason for _, _, reason in failed):
        say(ACCOUNT_REFUSAL_LINE)


def _failed(exc: Exception, say: Say, explain: Callable[[], None] | None = None) -> int:
    say("")
    say(f"DEPLOY FAILED: {exc}")
    if explain is not None:
        explain()
        say("")
    say("The run may be half created, and what exists costs money.")
    say("Run bin/inventory.sh to see what exists and bin/panic-teardown.sh to delete it.")
    return guard.EXIT_FAILED


def _prepare(
    settings: guard.Settings,
    variant: str,
    dialect: str,
    tools: tuple[str, ...],
    hours: int,
    not_empty: bool,
    say: Say,
    *,
    memory: bool = True,
) -> tuple[Aws, guard.Caller, inventory.Inventory, record.RunRecord]:
    """Everything a deploy does before it shows its plan. Reads only."""
    # The record of this machine decides about memory before AWS is asked anything
    record.require_same_memory(record.load(settings), memory, settings, dialect)
    aws, caller = preflight(settings, tools, say)
    existing_record = record.pin(settings, caller)
    require_boundary(aws, caller, say)
    collector = inventory.Collector(aws, settings.names)
    existing = collector.collect()
    _describe_existing(existing, existing_record, settings, say)
    require_dedicated_account(collector, settings, not_empty, say)
    planned = record.planned(
        settings, caller, existing_record, dialect, variant, hours, memory=memory
    )
    if existing_record is not None and existing_record.active:
        say(
            f"This run has a record: first deployed {existing_record.created_utc}; its time "
            "to be torn down by stays as it was set then."
        )
    return aws, caller, existing, planned


# ---------------------------------------------------------------------------
# CloudFormation
# ---------------------------------------------------------------------------


def _cloudformation_deploy(
    aws: Aws,
    settings: guard.Settings,
    variant: str,
    image_tag: str,
    expires_utc: str,
    *,
    runtimes: bool,
    memory: bool,
) -> None:
    aws.run(
        "cloudformation",
        "deploy",
        "--template-file",
        str(KIT_DIR / "cloudformation" / f"{variant}.yml"),
        "--stack-name",
        settings.names.stack,
        "--parameter-overrides",
        f"RunId={settings.run_id}",
        f"ImageTag={image_tag}",
        f"DeployRuntimes={'true' if runtimes else 'false'}",
        f"DeployMemory={'true' if memory else 'false'}",
        "--capabilities",
        "CAPABILITY_NAMED_IAM",
        "--tags",
        f"{naming.PROJECT_TAG_KEY}={naming.PROJECT_TAG_VALUE}",
        f"{naming.RUN_TAG_KEY}={settings.run_id}",
        # On the stack, and through it on every resource of the stack
        f"{naming.EXPIRY_TAG_KEY}={expires_utc}",
        "--no-fail-on-empty-changeset",
        timeout=_STACK_TIMEOUT_SECONDS,
        text_output=True,
    )


def deploy_cloudformation(
    settings: guard.Settings,
    variant: str,
    image_tag: str,
    *,
    hours: int = record.DEFAULT_EXPIRY_HOURS,
    not_empty: bool = False,
    memory: bool = True,
    say: Say = guard.say,
    confirm: Confirm = guard.confirm,
) -> int:
    aws, caller, existing, planned = _prepare(
        settings, variant, "cloudformation", ("aws", "docker"), hours, not_empty, say, memory=memory
    )
    print_plan(settings, variant, "CloudFormation", planned, say)
    say("Steps: create the stack without runtimes, push the image, add the runtimes.")
    _confirm_deploy(settings, variant, confirm)
    # From here on something may exist: the record says where, before anything is created
    record.save(settings, planned)
    try:
        if existing.of_kind(inventory.RUNTIME):
            # Creating "without runtimes" would delete the ones that exist
            say("")
            say("The runtimes of this run exist: updating the stack in one step.")
        else:
            say("")
            say("Step 1 of 3: the stack without runtimes. This takes a few minutes.")
            _cloudformation_deploy(
                aws,
                settings,
                variant,
                image_tag,
                planned.expires_utc,
                runtimes=False,
                memory=planned.memory,
            )
        build_and_push(aws, caller, settings, image_tag, say)
        say("")
        say("Last step: the complete stack. This takes several minutes.")
        _cloudformation_deploy(
            aws,
            settings,
            variant,
            image_tag,
            planned.expires_utc,
            runtimes=True,
            memory=planned.memory,
        )
        put_secret_markers(aws, settings, say)
    except (CommandFailedError, runner.ToolMissingError) as exc:
        if isinstance(exc, CommandFailedError) and exc.what == "cloudformation deploy":
            return _failed(exc, say, lambda: explain_stack_failure(aws, settings, say))
        return _failed(exc, say)
    record.mark(settings, record.DEPLOYED)
    _after(settings, variant, "CloudFormation", planned, say)
    return guard.EXIT_OK


# ---------------------------------------------------------------------------
# Terraform
# ---------------------------------------------------------------------------


def prepare_terraform_directory(settings: guard.Settings, variant: str) -> Path:
    """Copy the configuration of ``variant`` into the run directory, keeping the state there."""
    work = guard.private_dir(settings, "terraform")
    for stale in work.glob("*.tf"):
        stale.unlink()
    for source in sorted((KIT_DIR / "terraform" / variant).glob("*.tf")):
        shutil.copyfile(source, work / source.name)
    return work


def scrubbed_plan(plan_json: str, caller: guard.Caller, settings: guard.Settings) -> str:
    """The plan as JSON for the scanner, without the account, the caller or the profile name."""
    plan = json.loads(plan_json)
    variables = plan.get("variables") if isinstance(plan, dict) else None
    if isinstance(variables, dict) and isinstance(variables.get("aws_profile"), dict):
        variables["aws_profile"]["value"] = "lab-profile"
    scrubber = scrub.Scrubber(
        account=caller.account,
        caller_texts=caller.identifying_texts(),
        mode=scrub.FIXTURE,
        known=settings.known_texts(),
    )
    return scrubber.render(plan)


def deploy_terraform(
    settings: guard.Settings,
    variant: str,
    image_tag: str,
    *,
    hours: int = record.DEFAULT_EXPIRY_HOURS,
    not_empty: bool = False,
    memory: bool = True,
    say: Say = guard.say,
    confirm: Confirm = guard.confirm,
) -> int:
    refuse_terraform_without_memory(memory)
    aws, caller, _, planned = _prepare(
        settings, variant, "terraform", ("aws", "docker", "terraform"), hours, not_empty, say
    )
    work = prepare_terraform_directory(settings, variant)
    variables = teardown.terraform_variables(settings, image_tag, planned.expires_utc)
    say("")
    say(f"Terraform runs in {guard.shown_path(work)}; its state stays there.")
    try:
        runner.run_tool("terraform", ["init", "-input=false", NO_COLOR], cwd=work, show=say)
        runner.run_tool("terraform", ["validate", NO_COLOR], cwd=work, show=say)
        runner.run_tool(
            "terraform",
            ["plan", "-input=false", NO_COLOR, *variables, f"-out={PLAN_FILE}"],
            cwd=work,
            show=say,
        )
        plan_json = runner.run_tool(
            "terraform", ["show", "-json", PLAN_FILE], cwd=work, capture=True
        )
        scrub.write_private(
            guard.private_dir(settings, "scan-inputs") / f"terraform-plan.{variant}.json",
            scrubbed_plan(plan_json, caller, settings),
        )
    except (CommandFailedError, runner.ToolMissingError, scrub.ScrubError, ValueError) as exc:
        say("")
        say(f"STOPPED before anything was changed: {exc}")
        return guard.EXIT_FAILED
    finally:
        (work / PLAN_FILE).unlink(missing_ok=True)  # it holds the account id; the plan is re-made
    print_plan(settings, variant, "Terraform", planned, say)
    say("The Terraform plan above shows everything that will be created. It is applied in two")
    say("steps, and Terraform plans again for each: the repositories, then, after the image is")
    say("pushed, everything else.")
    _confirm_deploy(settings, variant, confirm)
    # From here on something may exist: the record says where, before anything is created
    record.save(settings, planned)
    try:
        say("")
        say("Step 1 of 3: the two repositories.")
        runner.run_tool(
            "terraform",
            [
                "apply",
                "-input=false",
                "-auto-approve",
                NO_COLOR,
                "-target=aws_ecr_repository.agent_a",
                "-target=aws_ecr_repository.agent_b",
                *variables,
            ],
            cwd=work,
            show=say,
        )
        build_and_push(aws, caller, settings, image_tag, say)
        say("")
        say("Last step: everything else. This takes several minutes.")
        runner.run_tool(
            "terraform",
            ["apply", "-input=false", "-auto-approve", NO_COLOR, *variables],
            cwd=work,
            show=say,
        )
        put_secret_markers(aws, settings, say)
    except (CommandFailedError, runner.ToolMissingError) as exc:
        return _failed(exc, say)
    record.mark(settings, record.DEPLOYED)
    _after(settings, variant, "Terraform", planned, say)
    return guard.EXIT_OK

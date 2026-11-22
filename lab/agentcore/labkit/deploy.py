"""Deploy one lab stack, with CloudFormation or with Terraform.

The order is the same for both:

1. the checks of ``guard``: acknowledgment flag, named profile, Region, run id;
2. read-only preflight: the tools exist, the caller is not the account root,
   and what of this run already exists;
3. the plan and the estimated cost are printed;
4. a line typed at a terminal confirms; nothing has been changed before it;
5. the repositories are created, the image of the proof agent is built and
   pushed, and then everything else is created. A runtime cannot be created
   before its image exists, which is why there are two steps;
6. the two lab secrets get their marker text, which is not a secret.

With Terraform the plan in step 3 is the output of ``terraform plan``, which
reads from AWS and changes nothing. Terraform runs in a copy of the
configuration under the run directory, outside git, and keeps its state there.

Applying the fixed stack to a run that holds the vulnerable one changes the
roles in place: both stacks use the same names.
"""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Final

from labkit import costs, guard, inventory, naming, runner, scrub, teardown
from labkit.lab import KIT_DIR
from labkit.runner import Aws, CommandFailedError

Say = Callable[[str], None]
Confirm = Callable[[str], None]

_STACK_TIMEOUT_SECONDS: Final = 3600
_IMAGE_TAG = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
PLAN_FILE: Final = "lab.tfplan"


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
    caller = guard.caller_from_answer(aws.run("sts", "get-caller-identity"))
    guard.refuse_root(caller)
    say(f"Profile {settings.profile}: an IAM {caller.kind}, {caller.account_hint}.")
    say(f"Region {settings.region}, run id {settings.run_id}.")
    return aws, caller


def _describe_existing(existing: inventory.Inventory, say: Say) -> None:
    if existing.problems:
        raise guard.Refusal(
            "could not look at what already exists ("
            + "; ".join(existing.problems)
            + "); the lab identity needs the permissions in iam/lab-operator-policy.json"
        )
    if existing.found:
        say("")
        say("This run id already has resources; the deploy will update them in place:")
        for item in sorted(existing.found, key=lambda found: (found.kind, found.name)):
            say(f"  {item.kind}  {item.name}")


def print_plan(settings: guard.Settings, variant: str, dialect: str, say: Say) -> None:
    say("")
    say(f"PLAN: deploy the {variant} stack with {dialect}.")
    say(costs.render_plan(variant, settings.names.prefix))
    say(
        f"Every resource is tagged {naming.PROJECT_TAG_KEY}={naming.PROJECT_TAG_VALUE} and "
        f"{naming.RUN_TAG_KEY}={settings.run_id}."
    )
    if variant == "vulnerable":
        say("")
        say("WARNING: the vulnerable stack is deliberately over-permissioned. Its shared role")
        say("can read every AgentCore memory, invoke every AgentCore runtime and pull every")
        say("ECR image of this account in this Region. Use a sandbox account that holds")
        say("nothing else there, and tear the stack down the same day.")
    say("")
    say(costs.render_cost())
    say("")
    say(f"Files of this run are kept in {settings.run_dir}")


def _confirm_deploy(settings: guard.Settings, variant: str, confirm: Confirm) -> None:
    confirm(f"deploy {settings.run_id} {variant}")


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
    )
    runner.docker_login_to_ecr(aws, registry)
    try:
        for reference in references:
            runner.run_tool("docker", ["push", reference])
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


def _after(settings: guard.Settings, variant: str, dialect: str, say: Say) -> None:
    say("")
    say(f"The {variant} stack of run {settings.run_id} is deployed with {dialect}.")
    say(f"It costs about ${costs.idle_usd_per_hour():.4f} per hour while it exists.")
    say("Next: the proofs in proofs/, then bin/record-collector.sh, then the teardown.")
    say("To stop at any time: bin/panic-teardown.sh with the same profile, Region and run id.")


def _failed(exc: Exception, say: Say) -> int:
    say("")
    say(f"DEPLOY FAILED: {exc}")
    say("The run may be half created, and what exists costs money.")
    say("Run bin/inventory.sh to see what exists and bin/panic-teardown.sh to delete it.")
    return guard.EXIT_FAILED


# ---------------------------------------------------------------------------
# CloudFormation
# ---------------------------------------------------------------------------


def _cloudformation_deploy(
    aws: Aws, settings: guard.Settings, variant: str, image_tag: str, *, runtimes: bool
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
        "--capabilities",
        "CAPABILITY_NAMED_IAM",
        "--tags",
        f"{naming.PROJECT_TAG_KEY}={naming.PROJECT_TAG_VALUE}",
        f"{naming.RUN_TAG_KEY}={settings.run_id}",
        "--no-fail-on-empty-changeset",
        timeout=_STACK_TIMEOUT_SECONDS,
        text_output=True,
    )


def deploy_cloudformation(
    settings: guard.Settings,
    variant: str,
    image_tag: str,
    *,
    say: Say = guard.say,
    confirm: Confirm = guard.confirm,
) -> int:
    aws, caller = preflight(settings, ("aws", "docker"), say)
    existing = inventory.collect(aws, settings.names)
    _describe_existing(existing, say)
    print_plan(settings, variant, "CloudFormation", say)
    say("Steps: create the stack without runtimes, push the image, add the runtimes.")
    _confirm_deploy(settings, variant, confirm)
    guard.prepare_run_dir(settings)
    try:
        if existing.of_kind(inventory.RUNTIME):
            # Creating "without runtimes" would delete the ones that exist
            say("")
            say("The runtimes of this run exist: updating the stack in one step.")
        else:
            say("")
            say("Step 1 of 3: the stack without runtimes. This takes a few minutes.")
            _cloudformation_deploy(aws, settings, variant, image_tag, runtimes=False)
        build_and_push(aws, caller, settings, image_tag, say)
        say("")
        say("Last step: the complete stack. This takes several minutes.")
        _cloudformation_deploy(aws, settings, variant, image_tag, runtimes=True)
        put_secret_markers(aws, settings, say)
    except (CommandFailedError, runner.ToolMissingError) as exc:
        return _failed(exc, say)
    _after(settings, variant, "CloudFormation", say)
    return guard.EXIT_OK


# ---------------------------------------------------------------------------
# Terraform
# ---------------------------------------------------------------------------


def prepare_terraform_directory(settings: guard.Settings, variant: str) -> Path:
    """Copy the configuration of ``variant`` into the run directory, keeping the state there."""
    work = guard.prepare_run_dir(settings) / "terraform"
    work.mkdir(mode=0o700, exist_ok=True)
    for stale in work.glob("*.tf"):
        stale.unlink()
    for source in sorted((KIT_DIR / "terraform" / variant).glob("*.tf")):
        shutil.copyfile(source, work / source.name)
    return work


def scrubbed_plan(plan_json: str, caller: guard.Caller) -> str:
    """The plan as JSON for the scanner, without the account, the caller or the profile name."""
    plan = json.loads(plan_json)
    variables = plan.get("variables") if isinstance(plan, dict) else None
    if isinstance(variables, dict) and isinstance(variables.get("aws_profile"), dict):
        variables["aws_profile"]["value"] = "lab-profile"
    scrubber = scrub.Scrubber(
        account=caller.account, caller_texts=caller.identifying_texts(), mode=scrub.FIXTURE
    )
    return scrubber.render(plan)


def deploy_terraform(
    settings: guard.Settings,
    variant: str,
    image_tag: str,
    *,
    say: Say = guard.say,
    confirm: Confirm = guard.confirm,
) -> int:
    aws, caller = preflight(settings, ("aws", "docker", "terraform"), say)
    existing = inventory.collect(aws, settings.names)
    _describe_existing(existing, say)
    work = prepare_terraform_directory(settings, variant)
    variables = teardown.terraform_variables(settings, image_tag)
    say("")
    say(f"Terraform runs in {work}; its state stays there.")
    try:
        runner.run_tool("terraform", ["init", "-input=false"], cwd=work)
        runner.run_tool("terraform", ["validate"], cwd=work)
        runner.run_tool(
            "terraform", ["plan", "-input=false", *variables, f"-out={PLAN_FILE}"], cwd=work
        )
        plan_json = runner.run_tool(
            "terraform", ["show", "-json", PLAN_FILE], cwd=work, capture=True
        )
        scrub.write_private(
            settings.run_dir / "scan-inputs" / f"terraform-plan.{variant}.json",
            scrubbed_plan(plan_json, caller),
        )
    except (CommandFailedError, runner.ToolMissingError, scrub.ScrubError, ValueError) as exc:
        say("")
        say(f"STOPPED before anything was changed: {exc}")
        return guard.EXIT_FAILED
    finally:
        (work / PLAN_FILE).unlink(missing_ok=True)  # it holds the account id; the plan is re-made
    print_plan(settings, variant, "Terraform", say)
    say("The Terraform plan above is what will be applied, in two steps: the repositories,")
    say("then, after the image is pushed, everything else.")
    _confirm_deploy(settings, variant, confirm)
    try:
        say("")
        say("Step 1 of 3: the two repositories.")
        runner.run_tool(
            "terraform",
            [
                "apply",
                "-input=false",
                "-auto-approve",
                "-target=aws_ecr_repository.agent_a",
                "-target=aws_ecr_repository.agent_b",
                *variables,
            ],
            cwd=work,
        )
        build_and_push(aws, caller, settings, image_tag, say)
        say("")
        say("Last step: everything else. This takes several minutes.")
        runner.run_tool(
            "terraform", ["apply", "-input=false", "-auto-approve", *variables], cwd=work
        )
        put_secret_markers(aws, settings, say)
    except (CommandFailedError, runner.ToolMissingError) as exc:
        return _failed(exc, say)
    _after(settings, variant, "Terraform", say)
    return guard.EXIT_OK

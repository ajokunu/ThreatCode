"""What every lab script checks before it starts anything.

The rules, in the order they are checked:

1. A script that creates, changes or deletes anything in AWS needs the
   acknowledgment flag, spelled out in full. There is no short form and no
   environment variable that stands in for it.
2. Every script needs ``--profile NAME``. There is no default. The profile
   named ``default`` is refused, because a lab identity is a dedicated one.
   ``AWS_PROFILE`` and credentials in the environment are never used: the
   child processes get an environment built from an allowlist (see
   ``child_environment``), so the profile on the command line is the only
   source of credentials.
3. Every script needs ``--region`` and ``--run-id``, also without defaults.
4. A deploy prints its plan and its cost and then waits for a line typed at a
   terminal. Input from a pipe or a file is refused.
5. The account root is refused as the caller.

A refusal ends the script with exit code 2 before any other program has been
started.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, NoReturn, TextIO

from labkit import naming

ACK_FLAG: Final = "--i-understand-this-creates-billable-resources"
ACK_DEST: Final = "acknowledged"

EXIT_OK: Final = 0
EXIT_FAILED: Final = 1
EXIT_REFUSED: Final = 2
EXIT_REMAINS: Final = 3
"""The inventory found lab resources."""
EXIT_UNEXPECTED: Final = 4
"""A proof ended differently from what the stack is expected to show."""

DEFAULT_OUT_DIR: Final = "~/threatcode-lab-runs/agentcore"

# A profile name is put on a command line and into a Terraform variable. These
# characters are what AWS's own tools produce; none of them means anything to a
# shell. A profile with another name has to be renamed first.
_PROFILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@+=-]{0,127}")
_REGION_NAME = re.compile(r"[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}")
_REFUSED_PROFILES: Final = frozenset({"default"})


class Refusal(Exception):  # noqa: N818 - a refusal is the script working as intended
    """The script will not run as it was started. Nothing has been changed."""


@dataclass(frozen=True)
class Settings:
    """What a script was told on its command line, after the checks."""

    profile: str
    region: str
    run_id: str
    out_dir: Path
    acknowledged: bool

    @property
    def names(self) -> naming.Names:
        return naming.Names(self.run_id)

    @property
    def run_dir(self) -> Path:
        """Where this run keeps its transcripts, recordings and Terraform working copy."""
        return self.out_dir / self.run_id


class _Parser(argparse.ArgumentParser):
    """An argument parser whose every complaint is a refusal with exit code 2."""

    def error(self, message: str) -> NoReturn:
        raise Refusal(f"{self.prog}: {message}")


def parser(prog: str, description: str, *, mutating: bool) -> argparse.ArgumentParser:
    """The options every lab script takes. ``mutating`` adds the acknowledgment flag."""
    built = _Parser(
        prog=prog,
        description=description,
        allow_abbrev=False,  # the acknowledgment flag has no short form
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    built.add_argument(
        "--profile",
        metavar="NAME",
        help="the AWS CLI profile to use; required, no default, and not the profile "
        "named default; AWS_PROFILE and credentials in the environment are ignored",
    )
    built.add_argument("--region", metavar="REGION", help="the AWS Region; required, no default")
    built.add_argument(
        "--run-id",
        metavar="ID",
        help="names this run: 3 to 10 lower-case letters and digits, a letter first; "
        "it is part of every resource name and the value of the RunId tag",
    )
    built.add_argument(
        "--out-dir",
        metavar="DIR",
        default=DEFAULT_OUT_DIR,
        help="where transcripts, recordings and Terraform state are kept; must lie "
        f"outside every git work tree (default: {DEFAULT_OUT_DIR})",
    )
    if mutating:
        built.add_argument(
            ACK_FLAG,
            dest=ACK_DEST,
            action="store_true",
            help="required: this script creates, changes or deletes resources of the "
            "lab in your AWS account, and the lab's resources cost money while they exist",
        )
    built.set_defaults(mutating=mutating)
    return built


def check_profile(profile: object) -> str:
    if not isinstance(profile, str) or not profile:
        raise Refusal(
            "no profile: pass --profile NAME. There is no default profile, and neither "
            "AWS_PROFILE nor credentials in the environment are used."
        )
    if profile.lower() in _REFUSED_PROFILES:
        raise Refusal(
            "the profile named default is refused: create a dedicated profile for the lab "
            "identity (see iam/README.md) and name it with --profile."
        )
    if _PROFILE_NAME.fullmatch(profile) is None:
        raise Refusal(
            "the profile name may hold letters, digits and _ . @ + = - only, and must "
            "start with a letter or a digit."
        )
    return profile


def check_region(region: object) -> str:
    if not isinstance(region, str) or _REGION_NAME.fullmatch(region) is None:
        raise Refusal("no Region: pass --region REGION, for example --region us-west-2.")
    return region


def check_out_dir(raw: str) -> Path:
    """An absolute directory outside every git work tree. It is not created here."""
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise Refusal(f"--out-dir must be an absolute path or start with ~: {raw!r}")
    path = Path(os.path.normpath(path))
    resolved = path.resolve()
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            raise Refusal(
                f"--out-dir {path} lies inside the git work tree {candidate}; transcripts, "
                "recordings and Terraform state must stay outside git."
            )
    return path


def settle(arguments: argparse.Namespace) -> Settings:
    """Apply rules 1 to 3 to parsed arguments. Starts nothing and reads no file."""
    mutating = bool(getattr(arguments, "mutating", False))
    acknowledged = bool(getattr(arguments, ACK_DEST, False))
    if mutating and not acknowledged:
        raise Refusal(
            f"this script changes resources in your AWS account and refuses to run without "
            f"{ACK_FLAG}. Read RUNBOOK.md and COSTS.md first."
        )
    profile = check_profile(arguments.profile)
    region = check_region(arguments.region)
    try:
        run_id = naming.check_run_id(arguments.run_id)
    except naming.NamingError as exc:
        raise Refusal(f"no usable --run-id: {exc}") from exc
    return Settings(
        profile=profile,
        region=region,
        run_id=run_id,
        out_dir=check_out_dir(arguments.out_dir),
        acknowledged=acknowledged,
    )


def parse(
    built: argparse.ArgumentParser, argv: Sequence[str]
) -> tuple[argparse.Namespace, Settings]:
    arguments = built.parse_args(list(argv))
    return arguments, settle(arguments)


# ---------------------------------------------------------------------------
# The environment of every child process
# ---------------------------------------------------------------------------

# THE ALLOWLIST: the only variables of this process that a child process sees.
# Everything else is left out without being named: access keys and tokens in
# any form, AWS_PROFILE, another config or credentials file, a web identity or
# container credential, a proxy, an endpoint override, TF_VAR_ and TF_CLI_ARGS
# variables, and whatever a later version of a tool learns to read.
_PASSED_ALWAYS: Final = (
    "PATH",  # where aws, terraform and docker are
    "HOME",  # where ~/.aws, ~/.docker and ~/.terraform.d are
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TERM",
)
_PASSED_TO: Final[dict[str, tuple[str, ...]]] = {
    "aws": (),
    # Where the provider cache and a registry mirror are configured. They choose
    # where plugins come from, not which account is used.
    "terraform": ("TF_PLUGIN_CACHE_DIR", "TF_CLI_CONFIG_FILE"),
    # Which local Docker engine builds the image
    "docker": ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "XDG_RUNTIME_DIR"),
}
_FORCED: Final[dict[str, dict[str, str]]] = {
    "aws": {
        "AWS_PAGER": "",
        "AWS_CLI_AUTO_PROMPT": "off",
        # No instance or container credentials, and AWS's own endpoints only
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
    },
    "terraform": {
        "TF_IN_AUTOMATION": "1",
        "TF_INPUT": "0",
        "CHECKPOINT_DISABLE": "1",
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
    },
    "docker": {"DOCKER_CLI_HINTS": "false"},
}


def child_environment(tool: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    """The environment of a child process: the allowlisted names, then the forced ones.

    ``extra`` is for values this package computes itself, such as ``TF_DATA_DIR``.
    """
    if tool not in _PASSED_TO:
        raise Refusal(f"this package starts aws, terraform and docker only, not {tool!r}")
    passed = (*_PASSED_ALWAYS, *_PASSED_TO[tool])
    environment = {name: os.environ[name] for name in passed if name in os.environ}
    environment.update(_FORCED[tool])
    if extra:
        environment.update(extra)
    return environment


# ---------------------------------------------------------------------------
# Confirmation and the caller
# ---------------------------------------------------------------------------


def confirm(expected: str, *, stdin: TextIO | None = None, out: TextIO | None = None) -> None:
    """Wait for ``expected`` to be typed at a terminal; anything else is a refusal."""
    source = sys.stdin if stdin is None else stdin
    sink = sys.stderr if out is None else out
    if source is None or not source.isatty():
        raise Refusal(
            "this step needs a line typed at a terminal, and standard input is not one. "
            "Nothing was changed. Run the script yourself in an interactive shell."
        )
    sink.write(f'\nType "{expected}" and press Enter to continue. Anything else stops here.\n> ')
    sink.flush()
    answer = source.readline()
    if answer.strip() != expected:
        raise Refusal("not confirmed. Nothing was changed.")


_CALLER_ARN = re.compile(
    r"arn:(?P<partition>aws[a-z-]*):(?:iam|sts)::(?P<account>[0-9]{12}):(?P<rest>.+)"
)


@dataclass(frozen=True)
class Caller:
    """Who the profile is, as ``sts get-caller-identity`` answered."""

    account: str
    arn: str
    user_id: str

    @property
    def is_root(self) -> bool:
        found = _CALLER_ARN.fullmatch(self.arn)
        return found is not None and found.group("rest") == "root"

    @property
    def account_hint(self) -> str:
        """Enough of the account id to recognise the account, and no more."""
        return f"account ending in {self.account[-4:]}"

    @property
    def kind(self) -> str:
        found = _CALLER_ARN.fullmatch(self.arn)
        rest = found.group("rest") if found else ""
        return rest.split("/", 1)[0] if rest else "unknown"

    def identifying_texts(self) -> tuple[str, ...]:
        """Every text of the caller that must not reach a transcript, longest first."""
        texts = {self.arn, self.user_id, self.account}
        found = _CALLER_ARN.fullmatch(self.arn)
        if found is not None:
            parts = found.group("rest").split("/")[1:]
            # A role name, a session name or a user name. Short ones would match
            # ordinary words, so they are left to the patterns of the scrubber.
            texts.update(part for part in parts if len(part) >= 4)
        texts.update(part for part in self.user_id.split(":") if len(part) >= 4)
        texts.discard("")
        return tuple(sorted(texts, key=lambda text: (-len(text), text)))


def caller_from_answer(answer: object) -> Caller:
    if not isinstance(answer, dict):
        raise Refusal("sts get-caller-identity did not answer with an object")
    account, arn, user_id = answer.get("Account"), answer.get("Arn"), answer.get("UserId")
    if (
        not isinstance(account, str)
        or not isinstance(arn, str)
        or not isinstance(user_id, str)
        or re.fullmatch(r"[0-9]{12}", account) is None
    ):
        raise Refusal("sts get-caller-identity answered in a form this script does not know")
    return Caller(account=account, arn=arn, user_id=user_id)


def refuse_root(caller: Caller) -> None:
    if caller.is_root:
        raise Refusal(
            "the profile is the root user of the account. The lab does not need root and "
            "refuses it: create the lab identity described in iam/README.md."
        )


def prepare_run_dir(settings: Settings) -> Path:
    """Create the directory of this run, readable by its owner only."""
    run_dir = settings.run_dir
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    run_dir.chmod(0o700)
    return run_dir


def say(text: str = "", *, out: TextIO | None = None) -> None:
    sink = sys.stdout if out is None else out
    sink.write(text + "\n")
    sink.flush()

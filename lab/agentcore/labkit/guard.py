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

Everything a script shows goes through ``say`` or ``complain``, and from there
through the scrubber of ``terminal``: no line reaches the terminal unscrubbed,
whoever wrote it.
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
from labkit.terminal import TERMINAL

ACK_FLAG: Final = "--i-understand-this-creates-billable-resources"
ACK_DEST: Final = "acknowledged"

EXIT_OK: Final = 0
EXIT_FAILED: Final = 1
EXIT_REFUSED: Final = 2
EXIT_REMAINS: Final = 3
"""The inventory found lab resources."""
EXIT_UNEXPECTED: Final = 4
"""A proof ended differently from what the stack is expected to show."""
EXIT_UNPINNED: Final = 5
"""Nothing was found where the script looked, but no run record says where the run was
deployed, so this is not a confirmation that nothing remains."""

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

    def known_texts(self) -> tuple[str, ...]:
        """What the command line itself holds and the scripts show as it is.

        The profile name is not among them: the scripts never show it, because a
        profile is often named after a person or an account.
        """
        return (self.region, self.run_id, shown_path(self.out_dir), shown_path(self.run_dir))


class _Parser(argparse.ArgumentParser):
    """An argument parser whose every complaint is a refusal with exit code 2."""

    def error(self, message: str) -> NoReturn:
        raise Refusal(f"{self.prog}: {message}")

    def _print_message(self, message: str, file: object = None) -> None:
        # The help text takes the same way to the terminal as every other line
        to_standard_error = file is sys.stderr
        if message:
            TERMINAL.write(message, sys.stderr if to_standard_error else sys.stdout, end="")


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


def local_parser(prog: str, description: str) -> argparse.ArgumentParser:
    """The options of a command that reads this machine's run records and asks AWS nothing."""
    built = _Parser(
        prog=prog,
        description=description,
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    built.add_argument(
        "--out-dir",
        metavar="DIR",
        default=DEFAULT_OUT_DIR,
        help=f"where the lab keeps its runs (default: {DEFAULT_OUT_DIR})",
    )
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


def refuse_inside_git(path: Path, what: str) -> None:
    """Refuse ``path`` if, with every symbolic link followed, it lies in a git work tree."""
    resolved = path.resolve()
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            raise Refusal(
                f"{what} {shown_path(path)} lies inside the git work tree "
                f"{shown_path(candidate)}, directly or through a symbolic link; transcripts, "
                "recordings and Terraform state must stay outside git."
            )


def check_out_dir(raw: str) -> Path:
    """An absolute directory outside every git work tree. It is not created here."""
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise Refusal(f"--out-dir must be an absolute path or start with ~: {raw!r}")
    path = Path(os.path.normpath(path))
    refuse_inside_git(path, "--out-dir")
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
    settings = Settings(
        profile=profile,
        region=region,
        run_id=run_id,
        out_dir=check_out_dir(arguments.out_dir),
        acknowledged=acknowledged,
    )
    # The directory of the run may itself be a link to somewhere else
    refuse_inside_git(settings.run_dir, "the directory of this run,")
    return settings


def parse(
    built: argparse.ArgumentParser, argv: Sequence[str]
) -> tuple[argparse.Namespace, Settings]:
    arguments = built.parse_args(list(argv))
    settings = settle(arguments)
    TERMINAL.configure(settings.known_texts())
    return arguments, settings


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
        # Errors as "An error occurred (Code) when calling the X operation: message", the
        # one form runner._ERROR_LINE reads. The AWS CLI takes the format from this
        # variable before the profile's cli_error_format, which may say json, yaml, text
        # or table (awscli 2.34.63, clidriver.py _construct_cli_error_format_chain);
        # "legacy" writes the text of the error and nothing else (errorhandler.py
        # _display_structured_error). A CLI without the setting ignores the variable
        "AWS_CLI_ERROR_FORMAT": "legacy",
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


def _discard_pending_input(source: TextIO) -> None:
    """Throw away what was typed into the terminal before now, so that only a line typed
    after the prompt counts. A stream without a terminal's file descriptor, and a platform
    without ``termios``, are left as they are."""
    try:
        import termios
    except ImportError:  # Windows has no termios
        return
    try:
        termios.tcflush(source.fileno(), termios.TCIFLUSH)
    except (OSError, ValueError, AttributeError, termios.error):
        return  # no file descriptor, or not a terminal: nothing to discard


def confirm(
    run_id: str, what: str, *, stdin: TextIO | None = None, out: TextIO | None = None
) -> None:
    """Wait for the run id to be typed at a terminal; anything else is a refusal.

    The prompt does not show what has to be typed. The operator types the run
    id, which says that this run, and no other, is meant; a line that could be
    copied from the prompt would say nothing.
    """
    source = sys.stdin if stdin is None else stdin
    sink = sys.stderr if out is None else out
    if source is None or not source.isatty():
        raise Refusal(
            "this step needs a line typed at a terminal, and standard input is not one. "
            "Nothing was changed. Run the script yourself in an interactive shell."
        )
    _discard_pending_input(source)
    TERMINAL.write(
        f"\nTo {what}, type the run id of this run and press Enter. Anything else stops here.\n> ",
        sink,
        end="",
    )
    answer = source.readline()
    if answer.strip() != run_id:
        raise Refusal("not confirmed: that is not the run id of this run. Nothing was changed.")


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

    @property
    def partition(self) -> str:
        found = _CALLER_ARN.fullmatch(self.arn)
        return found.group("partition") if found else "aws"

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


def identify(answer: object) -> Caller:
    """The caller, as ``sts get-caller-identity`` answered.

    From here on the account id and every name of the caller are removed from
    whatever the script shows.
    """
    caller = caller_from_answer(answer)
    TERMINAL.know(caller.account, caller.identifying_texts())
    return caller


def refuse_root(caller: Caller) -> None:
    if caller.is_root:
        raise Refusal(
            "the profile is the root user of the account. The lab does not need root and "
            "refuses it: create the lab identity described in iam/README.md."
        )


def prepare_run_dir(settings: Settings) -> Path:
    """Create the directory of this run, readable by its owner only.

    A directory that is a symbolic link is refused: what a run writes must land
    where ``--out-dir`` says, not where a link points.
    """
    run_dir = settings.run_dir
    if run_dir.is_symlink():
        raise Refusal(
            f"the directory of this run, {shown_path(run_dir)}, is a symbolic link. Nothing "
            "was written. Remove the link, or name the directory it points to with --out-dir."
        )
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    refuse_inside_git(run_dir, "the directory of this run,")
    run_dir.chmod(0o700)
    return run_dir


def private_dir(settings: Settings, name: str) -> Path:
    """A directory inside the run directory, created for its owner only, and not a link."""
    folder = prepare_run_dir(settings) / name
    if folder.is_symlink():
        raise Refusal(
            f"{shown_path(folder)} is a symbolic link. Nothing was written. Remove the link."
        )
    folder.mkdir(mode=0o700, exist_ok=True)
    return folder


def shown_path(path: Path) -> str:
    """A path as the scripts show it: with ``~`` for the home directory, which names a person."""
    try:
        return "~/" + path.relative_to(Path.home()).as_posix()
    except (ValueError, RuntimeError):
        return str(path)


def show_as_is(texts: Sequence[str]) -> None:
    """Texts the command line of this command holds: the terminal shows them as they are."""
    TERMINAL.configure(tuple(texts))


def say(text: str = "", *, out: TextIO | None = None) -> None:
    """Show one line, or several, on standard output, scrubbed."""
    TERMINAL.write(text, sys.stdout if out is None else out)


def complain(text: str = "") -> None:
    """Show a line on standard error, scrubbed."""
    TERMINAL.write(text, sys.stderr)

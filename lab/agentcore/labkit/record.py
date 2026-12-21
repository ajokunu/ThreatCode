"""The record of one run: which account and Region it was deployed to, and until when.

A lab script is told its Region on the command line, and IAM roles are global
while everything else of the lab lives in one Region. Without a record, a
teardown or an inventory started with another ``--region`` (or another profile)
would look at the wrong place, find at most the roles, and report that nothing
is left while the billable resources still stand where they were deployed.

So a deploy writes ``run.json`` into the run directory before it changes
anything, and every later command for that run id holds itself to it:

- the Region on the command line must be the recorded one;
- the account of the caller must be the recorded one;
- otherwise the command refuses, and says which Region the run is in.

What the record holds:

- the run id and the Region;
- the account, as PBKDF2-HMAC-SHA256 of the account id with a random salt.
  The id itself is never written. An account id is twelve digits, so a plain
  hash of it could be searched in minutes; 600,000 rounds make that search
  slow, not impossible. The record is a private file and is not meant to be
  published. Salt and digest are written in letters only, so that no run of
  digits in them can be taken for an account id by a person or a scanner;
- the dialect and the stack that were deployed last;
- when the run was first deployed and when it is to be torn down by. The same
  time is on the tag ``ExpiresUtc`` of the lab's resources;
- whether the run has memory: ``false`` for a run deployed with
  ``--without-memory``, which creates no AgentCore Memory and so cannot run the
  two memory proofs (see ``proofs``). The proofs read it from here, and a deploy
  that contradicts it is refused; the inventory, the teardown and the recording
  do not read it. A record without the field is a run with memory;
- the state: ``deploying`` from the confirmation on, ``deployed`` when a deploy
  finished, ``torn-down`` when a teardown or an inventory found nothing left.

A run without a record can still be listed and, with ``--no-run-record``, torn
down. Such a command can only speak for the Region it was given, and never
says that nothing remains: it ends with exit code 5.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from labkit import guard, naming, scrub

RECORD_NAME: Final = "run.json"
RECORD_FORMAT: Final = 1
EXPIRY_TAG_KEY: Final = "ExpiresUtc"

DEPLOYING: Final = "deploying"
DEPLOYED: Final = "deployed"
TORN_DOWN: Final = "torn-down"
STATES: Final = (DEPLOYING, DEPLOYED, TORN_DOWN)

DEFAULT_EXPIRY_HOURS: Final = 12
MAX_EXPIRY_HOURS: Final = 24
"""The lab is a same-day lab: nothing is planned to stand longer."""

_ALGORITHM: Final = "pbkdf2-hmac-sha256"
_ROUNDS: Final = 600_000
# Hexadecimal with the digits written as letters: sixteen letters, a to p, and no digit
_SALT = re.compile(r"[a-p]{32}")
_DIGEST = re.compile(r"[a-p]{64}")
_DIGITS_AS_LETTERS: Final = str.maketrans("0123456789", "ghijklmnop")
_LETTERS_AS_DIGITS: Final = str.maketrans("ghijklmnop", "0123456789")
_LONG_DIGITS = re.compile(r"[0-9]{12,}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_TIME_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"

Say = Callable[[str], None]
Clock = Callable[[], datetime.datetime]


def now_utc() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def stamp(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.timezone.utc).strftime(_TIME_FORMAT)


def moment_of(text: str) -> datetime.datetime:
    return datetime.datetime.strptime(text, _TIME_FORMAT).replace(tzinfo=datetime.timezone.utc)


def new_salt() -> str:
    return secrets.token_hex(16).translate(_DIGITS_AS_LETTERS)


def account_digest(account: str, salt: str) -> str:
    """The form in which an account id is kept: never the id itself."""
    raw_salt = bytes.fromhex(salt.translate(_LETTERS_AS_DIGITS))
    digest = hashlib.pbkdf2_hmac("sha256", account.encode("ascii"), raw_salt, _ROUNDS)
    return digest.hex().translate(_DIGITS_AS_LETTERS)


@dataclass(frozen=True)
class RunRecord:
    run_id: str
    region: str
    account_salt: str
    account_digest: str
    dialect: str
    variant: str
    created_utc: str
    expires_utc: str
    state: str
    torn_down_utc: str = ""
    memory: bool = True
    """False for a run deployed with ``--without-memory``: no memory exists, none is expected."""

    def __post_init__(self) -> None:
        """Every field has a fixed shape, so the file can hold nothing else."""
        problems = [
            name
            for name, good in (
                ("run_id", re.fullmatch(naming.RUN_ID_PATTERN, self.run_id) is not None),
                ("region", _is_region(self.region)),
                ("account salt", _SALT.fullmatch(self.account_salt) is not None),
                ("account digest", _DIGEST.fullmatch(self.account_digest) is not None),
                ("dialect", self.dialect in naming.DIALECTS),
                ("variant", self.variant in naming.VARIANTS),
                ("created_utc", _TIME.fullmatch(self.created_utc) is not None),
                ("expires_utc", _TIME.fullmatch(self.expires_utc) is not None),
                ("state", self.state in STATES),
                (
                    "torn_down_utc",
                    self.torn_down_utc == "" or _TIME.fullmatch(self.torn_down_utc) is not None,
                ),
                ("memory", isinstance(self.memory, bool)),
            )
            if not good
        ]
        if problems:
            raise ValueError("not a run record: " + ", ".join(problems))

    @property
    def active(self) -> bool:
        """Whether something of the run may still exist."""
        return self.state != TORN_DOWN

    def is_account(self, account: str) -> bool:
        found = account_digest(account, self.account_salt)
        return hmac.compare_digest(found, self.account_digest)

    def overdue(self, now: datetime.datetime) -> bool:
        return self.active and now >= moment_of(self.expires_utc)

    def to_json(self) -> dict[str, Any]:
        return {
            "format": RECORD_FORMAT,
            "lab": naming.PROJECT_TAG_VALUE,
            "run_id": self.run_id,
            "region": self.region,
            "account": {
                "algorithm": _ALGORITHM,
                "rounds": _ROUNDS,
                "salt": self.account_salt,
                "digest": self.account_digest,
            },
            "dialect": self.dialect,
            "variant": self.variant,
            "created_utc": self.created_utc,
            "expires_utc": self.expires_utc,
            "state": self.state,
            "torn_down_utc": self.torn_down_utc,
            "memory": self.memory,
        }


def _is_region(region: object) -> bool:
    try:
        guard.check_region(region)
    except guard.Refusal:
        return False
    return True


def _from_json(loaded: object) -> RunRecord:
    if not isinstance(loaded, dict):
        raise ValueError("not a run record: not an object")
    account = loaded.get("account")
    if (
        loaded.get("format") != RECORD_FORMAT
        or loaded.get("lab") != naming.PROJECT_TAG_VALUE
        or not isinstance(account, dict)
        or account.get("algorithm") != _ALGORITHM
        or account.get("rounds") != _ROUNDS
    ):
        raise ValueError("not a run record of this version of the lab")
    texts = {
        name: loaded.get(name)
        for name in (
            "run_id",
            "region",
            "dialect",
            "variant",
            "created_utc",
            "expires_utc",
            "state",
            "torn_down_utc",
        )
    }
    texts["account_salt"] = account.get("salt")
    texts["account_digest"] = account.get("digest")
    if not all(isinstance(value, str) for value in texts.values()):
        raise ValueError("not a run record: a field is missing")
    # Records written before the option existed have no field: those runs have memory
    # (a value that is not true or false is refused by the record itself)
    return RunRecord(
        **{name: str(value) for name, value in texts.items()}, memory=loaded.get("memory", True)
    )


def record_path(run_dir: Path) -> Path:
    return run_dir / RECORD_NAME


def load(settings: guard.Settings) -> RunRecord | None:
    """The record of this run id, or None if there is none. A file that cannot be read refuses."""
    path = record_path(settings.run_dir)
    if not path.is_file():
        return None
    try:
        found = _from_json(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        raise guard.Refusal(
            f"the run record {guard.shown_path(path)} cannot be read ({type(exc).__name__}). "
            "It says where this run was deployed, so nothing is done without it. Look at the "
            "file; if it is lost for good, see --no-run-record of the teardown scripts."
        ) from exc
    if found.run_id != settings.run_id:
        raise guard.Refusal(
            f"the run record {guard.shown_path(path)} is of another run id. Nothing was done."
        )
    return found


def readable(settings: guard.Settings) -> bool:
    """Whether the record of this run id can be read. False for a file that is broken."""
    try:
        load(settings)
    except guard.Refusal:
        return False
    return True


def save(settings: guard.Settings, record: RunRecord) -> None:
    guard.prepare_run_dir(settings)
    text = json.dumps(record.to_json(), indent=2, sort_keys=True) + "\n"
    if _LONG_DIGITS.search(text):
        # Every field has a fixed shape and none of them can hold this; a last look all the same
        raise scrub.ScrubError("refusing to write a run record with twelve digits in a row")
    scrub.write_private(record_path(settings.run_dir), text)


def check_region(found: RunRecord, settings: guard.Settings) -> None:
    """Refuse a command started with another Region than the record's. Reads nothing from AWS."""
    if found.region != settings.region:
        raise guard.Refusal(
            f"run {settings.run_id} is recorded in Region {found.region}, and this command was "
            f"started with --region {settings.region}. Nothing was done. Start it again with "
            f"--region {found.region}."
        )


def pin(settings: guard.Settings, caller: guard.Caller) -> RunRecord | None:
    """Hold this command to the record of its run id. None when there is no record.

    Refuses when the Region on the command line or the account of the caller is
    not the recorded one. That is the whole point of the record: a command that
    looks at another Region or another account must not act, and must not say
    that nothing is there.
    """
    found = load(settings)
    if found is None:
        return None
    check_region(found, settings)
    if not found.is_account(caller.account):
        raise guard.Refusal(
            f"run {settings.run_id} was deployed to another account than the one this profile "
            f"belongs to ({caller.account_hint}). Nothing was done. Use the profile the run was "
            "deployed with."
        )
    return found


def require(settings: guard.Settings, caller: guard.Caller) -> RunRecord:
    """Like ``pin``, for a command that makes no sense without a deployed run."""
    found = pin(settings, caller)
    if found is None:
        raise guard.Refusal(
            f"there is no run record for run {settings.run_id} under "
            f"{guard.shown_path(settings.out_dir)}. This script works on a lab that a deploy "
            "script of this kit deployed from this machine, with the same --out-dir. Nothing "
            "was done."
        )
    if not found.active:
        raise guard.Refusal(
            f"the run record says that run {settings.run_id} was torn down at "
            f"{found.torn_down_utc}. Deploy it again first. Nothing was done."
        )
    return found


WITHOUT_MEMORY_FLAG: Final = "--without-memory"


def require_same_memory(
    existing: RunRecord | None,
    memory: bool,
    settings: guard.Settings,
    dialect: str = "cloudformation",
) -> None:
    """Refuse a deploy whose memory choice is not the one this run was deployed with.

    Reads the record only, so it runs before any call to AWS. A run is deployed
    with memory or without it; changing that in place would leave the stack, the
    roles and the run record saying different things, and a proof of a path that
    needs a memory would then run, or be counted as not run, on a wrong premise.
    A run that was torn down is free to choose again. The Terraform deploy has no
    flag to repeat, so for a run deployed without memory it gets its own message.
    """
    if existing is None or not existing.active or existing.memory == memory:
        return
    if dialect == "terraform" and not existing.memory:
        raise guard.Refusal(
            f"run {settings.run_id} was deployed without memory, as its run record says, and "
            "the Terraform deploy cannot do that: it always creates the memories, and it has "
            f"no {WITHOUT_MEMORY_FLAG}. Tear the run down first, or deploy this run with "
            "deploy-cloudformation.sh and its --without-memory, or use another run id. "
            "Nothing was changed."
        )
    if existing.memory:
        said = (
            f"{WITHOUT_MEMORY_FLAG} was given, but run {settings.run_id} was deployed with its "
            "memories"
        )
    else:
        said = (
            f"{WITHOUT_MEMORY_FLAG} was not given, but run {settings.run_id} was deployed "
            "without memory"
        )
    raise guard.Refusal(
        f"{said}, as its run record says. A run keeps that choice until it is torn down: "
        "either repeat the deploy with the choice the record holds, or tear the run down and "
        f"deploy it again, or use another run id. Nothing was changed."
    )


def expiry_hours(value: object) -> int:
    try:
        hours = int(str(value))
    except ValueError:
        hours = 0
    if not 1 <= hours <= MAX_EXPIRY_HOURS:
        raise guard.Refusal(
            f"--expires-in-hours takes a whole number from 1 to {MAX_EXPIRY_HOURS}: the lab is "
            "meant to be torn down the day it is deployed"
        )
    return hours


def planned(
    settings: guard.Settings,
    caller: guard.Caller,
    existing: RunRecord | None,
    dialect: str,
    variant: str,
    hours: int,
    clock: Clock = now_utc,
    *,
    memory: bool = True,
) -> RunRecord:
    """The record a deploy will write. Nothing is written here.

    A run that is still recorded as deployed keeps the times of its first
    deploy, so that its resources are not tagged anew: applying the fixed stack
    does not buy more time.
    """
    if existing is not None and existing.active:
        # ``require_same_memory`` has refused a deploy that contradicts the record by now
        return replace(existing, dialect=dialect, variant=variant, state=DEPLOYING)
    now = clock()
    salt = new_salt()
    return RunRecord(
        run_id=settings.run_id,
        region=settings.region,
        account_salt=salt,
        account_digest=account_digest(caller.account, salt),
        dialect=dialect,
        variant=variant,
        created_utc=stamp(now),
        expires_utc=stamp(now + datetime.timedelta(hours=hours)),
        state=DEPLOYING,
        memory=memory,
    )


def mark(settings: guard.Settings, state: str, clock: Clock = now_utc) -> None:
    """Set the state of the record of this run, if there is one."""
    found = load(settings)
    if found is None or found.state == state:
        return
    torn_down = stamp(clock()) if state == TORN_DOWN else ""
    save(settings, replace(found, state=state, torn_down_utc=torn_down))


# ---------------------------------------------------------------------------
# Every recorded run, for the reminder and the overdue command
# ---------------------------------------------------------------------------


def all_records(out_dir: Path) -> tuple[list[RunRecord], list[str]]:
    """Every run record under ``out_dir``, and the names of directories whose record is broken."""
    found: list[RunRecord] = []
    broken: list[str] = []
    try:
        candidates = sorted(path for path in out_dir.iterdir() if path.is_dir())
    except OSError:
        return [], []
    for run_dir in candidates:
        path = record_path(run_dir)
        if not path.is_file():
            continue
        try:
            entry = _from_json(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            broken.append(run_dir.name)
            continue
        if entry.run_id != run_dir.name:
            broken.append(run_dir.name)
            continue
        found.append(entry)
    # The name of a directory that is not a run id is somebody's text, not the lab's
    broken = [
        name if re.fullmatch(naming.RUN_ID_PATTERN, name) else "(a name that is not a run id)"
        for name in broken
    ]
    return found, broken


def run_ids(out_dir: Path) -> tuple[str, ...]:
    """The run ids this machine has records of. The scripts show them as they are."""
    entries, broken = all_records(out_dir)
    return (
        *(entry.run_id for entry in entries),
        *(name for name in broken if re.fullmatch(naming.RUN_ID_PATTERN, name)),
    )


def describe(entry: RunRecord) -> str:
    memory = "" if entry.memory else f", without memory ({naming.proof_coverage(False)[:-1]})"
    return (
        f"run {entry.run_id}: {entry.variant} stack, {entry.dialect}, Region {entry.region}"
        f"{memory}, deployed {entry.created_utc}, to be torn down by {entry.expires_utc}"
    )


def remind(out_dir: Path, say: Say, clock: Clock = now_utc) -> int:
    """Say, loudly, which recorded runs are past their time. Returns how many."""
    entries, _ = all_records(out_dir)
    late = [entry for entry in entries if entry.overdue(clock())]
    if not late:
        return 0
    say("=" * 78)
    for entry in late:
        say(f"OVERDUE: {describe(entry)}.")
        say(
            f"OVERDUE: it is still recorded as {entry.state}. Tear it down now: "
            f"bin/teardown-{entry.dialect}.sh or bin/panic-teardown.sh with --region "
            f"{entry.region} --run-id {entry.run_id}."
        )
    say("=" * 78)
    return len(late)


def overdue(out_dir: Path, say: Say, clock: Clock = now_utc) -> int:
    """List every recorded run that is not recorded as torn down. Asks AWS nothing.

    Exit code 0 when there is none, 3 when there is one, 1 when a record could
    not be read.
    """
    entries, broken = all_records(out_dir)
    now = clock()
    standing = [entry for entry in entries if entry.active]
    say(f"Run records under {guard.shown_path(out_dir)}: {len(entries)}.")
    for entry in standing:
        late = "OVERDUE" if entry.overdue(now) else "within its time"
        say(f"  {late}: {describe(entry)}; recorded as {entry.state}.")
    for name in broken:
        say(f"  PROBLEM: the run record in the directory {name} cannot be read.")
    if not standing and not broken:
        say("No recorded run is still deployed.")
        return guard.EXIT_OK
    if standing:
        say("")
        say("A record says what this machine deployed, not what exists now. For each run above,")
        say("run its teardown script, then bin/inventory.sh; both update the record.")
        return guard.EXIT_REMAINS
    return guard.EXIT_FAILED

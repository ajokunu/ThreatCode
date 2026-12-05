#!/usr/bin/env python3
"""Turn every unit of the manifest into scanner input, inside a container.

Usage::

    python corpus/agentcore/corpus_synthesize.py build       # build the tool image
    python corpus/agentcore/corpus_synthesize.py selftest    # prove the isolation
    python corpus/agentcore/corpus_synthesize.py run         # every unit without an outcome
    python corpus/agentcore/corpus_synthesize.py record      # write outcomes to the manifest
    python corpus/agentcore/corpus_synthesize.py status
    python corpus/agentcore/corpus_synthesize.py commands OWNER/NAME:UNIT_ID

A CloudFormation or SAM template is scanner input as it is. A CDK app becomes
CloudFormation templates through ``cdk synth``, a Terraform root module becomes plan
JSON through ``terraform plan`` and ``terraform show -json``. Both run code that this
project did not write, so both run only in a container, never on the host:

- two ``docker run`` per unit, one after the other, sharing one work volume. The work
  volume is a tmpfs with a fixed size, kept mounted between the two runs by an idle
  holder container that runs nothing of the sample;
- the ``deps`` run installs dependencies. Beyond its own loopback interface, its
  network reaches DNS at the configured resolvers and TCP 443 on public IPv4 addresses
  and nothing else: the entry script closes it down as root and then drops root and
  every capability before any tool starts (``container/entry.sh``);
- the ``synth`` run executes the sample with ``--network none``;
- the only host directory mounted is the clone of the one repository, read-only. What
  a container leaves for the host is copied out of the work volume as a stream that
  this script reads with a size limit. No credential, no AWS configuration, no
  environment variable of the host and no Docker socket is passed in, and the docker
  client runs with an empty configuration, so that it injects no proxy setting;
- every run has a memory, CPU, process, time and console output limit, a read-only
  root file system and no capability.

Every unit ends in exactly one state, written to ``outcome.json`` in its output
directory: ``as_is``, ``synthesized``, ``skipped`` with a reason, or ``failed`` with the
error text. ``record`` copies the outcomes into the manifest.

This script starts ``docker`` and nothing else. What a container wrote is read back
as untrusted data: it is checked against a strict shape, no link is followed and only
regular files are accepted.
"""

from __future__ import annotations

import argparse
import contextlib
import functools
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO, Any, Final

import corpus_common as common
from corpus_common import Cache, CorpusError, Manifest, Repository, Unit

CONTAINER_DIR: Final = common.CORPUS_DIR / "container"
IMAGE_REPOSITORY: Final = "threatcode-corpus-synth"
IMAGE_FILES: Final = ("Dockerfile", "entry.sh", "unit_driver.py", "docker-stub.sh")
DRIVER: Final = "/opt/threatcode-corpus/unit_driver.py"
ENTRY: Final = "/opt/threatcode-corpus/entry.sh"

# The account sample code runs as inside the container (see the Dockerfile).
SAMPLE_UID: Final = 10001
SAMPLE_USER: Final = f"{SAMPLE_UID}:{SAMPLE_UID}"
# What the entry script of the dependency phase needs to close the network down and
# then drop to the sample account. It gives all of them up before any tool starts.
DEPS_CAPABILITIES: Final = ("NET_ADMIN", "SETUID", "SETGID", "SETPCAP")
# IPv6 is off in the dependency phase, beneath the ip6tables rules of the entry script.
DEPS_SYSCTLS: Final = (
    "net.ipv6.conf.all.disable_ipv6=1",
    "net.ipv6.conf.default.disable_ipv6=1",
)

# Where the work volume is mounted, in the two runs and in the holder, and the
# directory in it where the driver leaves what the host reads back.
WORK_MOUNT: Final = "/work"
HOLD_MOUNT: Final = "/hold"
VOLUME_OUTPUT: Final = "out"

# The directory of a unit's output that holds what was copied out of the container.
CONTAINER_OUTPUT: Final = "synth"
OUTCOME_FILE: Final = "outcome.json"
MAX_OUTCOME_BYTES: Final = 200_000
MAX_INPUT_BYTES: Final = 100_000_000
# How deep and how long a path of the container's output may be; a deeper or longer
# member is left out, like a link. Scanner input lies a few levels down.
MAX_MEMBER_DEPTH: Final = 64
MAX_MEMBER_PATH: Final = 1000
# Which image tags and image ids passed the self-test, in the cache.
SELFTEST_RECORD: Final = "selftest-passed.json"
# The empty client configuration the docker CLI runs with, in the cache.
CLIENT_CONFIG: Final = "docker-client-config"

DRIVER_KIND: Final[Mapping[str, str]] = {
    common.METHOD_CDK: "cdk",
    common.METHOD_TERRAFORM: "terraform",
}

PHASE_DEPS: Final = "dependency"
PHASE_SYNTH: Final = "synthesis"


@dataclass(frozen=True)
class Limits:
    """What one container run may use, and what the host reads back from it."""

    memory: str = "4g"
    cpus: str = "4"
    processes: int = 2048
    temporary: str = "2g"
    # The work volume: a tmpfs of this size, holding the copy of the sample, its
    # dependencies and the output. The largest unit measured needed 1.7 GB.
    work: str = "3g"
    work_inodes: int = 1_000_000
    deps_seconds: int = 900
    synth_seconds: int = 600
    # What the host reads: console output of one run, and the output directory.
    console_bytes: int = 4_000_000
    output_bytes: int = 300_000_000
    output_entries: int = 20_000


# -- Command lines -------------------------------------------------------------------------


def image_tag() -> str:
    """The image name: it changes whenever a file the image is built from changes."""
    digest = hashlib.sha256()
    for name in IMAGE_FILES:
        digest.update(name.encode() + b"\0" + (CONTAINER_DIR / name).read_bytes() + b"\0")
    return f"{IMAGE_REPOSITORY}:{digest.hexdigest()[:12]}"


def build_command(tag: str) -> list[str]:
    return ["docker", "build", "--tag", tag, str(CONTAINER_DIR)]


def volume_name(unit: Unit) -> str:
    return "tc-corpus-" + hashlib.sha256(unit.key.encode()).hexdigest()[:16]


def holder_name(volume: str) -> str:
    return "tc-corpus-hold-" + volume.removeprefix("tc-corpus-")


def _mountable(path: Path) -> str:
    text = str(path)
    if "," in text or "\n" in text or not path.is_absolute():
        raise CorpusError(f"{text!r} cannot be mounted: use a cache path without a comma")
    return text


def volume_create_command(volume: str, limits: Limits) -> list[str]:
    """A work volume that is a tmpfs of a fixed size, owned by the sample account."""
    options = (
        f"size={limits.work},nr_inodes={limits.work_inodes},"
        f"uid={SAMPLE_UID},gid={SAMPLE_UID},mode=0755,nosuid,nodev"
    )
    return [
        "docker", "volume", "create", "--driver", "local",
        "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt", f"o={options}",
        volume,
    ]  # fmt: skip


def holder_command(*, image: str, name: str, volume: str) -> list[str]:
    """The idle container that keeps the work volume mounted between the two runs.

    A tmpfs volume loses its content when no container has it mounted. The holder
    mounts it read-only and sleeps; it runs nothing of the sample, has no network and
    no capability, and is what the host copies the output out of.
    """
    return [
        "docker", "run", "--detach", "--rm", "--init", "--name", name, "--pull", "never",
        "--log-driver", "none", "--network", "none", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--read-only", "--user", SAMPLE_USER,
        "--memory", "32m", "--memory-swap", "32m", "--cpus", "0.1", "--pids-limit", "8",
        "--mount", f"type=volume,source={volume},target={HOLD_MOUNT},readonly",
        image, "sleep", "infinity",
    ]  # fmt: skip


def copy_out_command(holder: str) -> list[str]:
    """The output directory of the work volume, as a tar stream on standard output."""
    return ["docker", "cp", f"{holder}:{HOLD_MOUNT}/{VOLUME_OUTPUT}", "-"]


def run_arguments(*, name: str, sample: Path, volume: str, limits: Limits) -> list[str]:
    """What both runs of a unit share: the limits, and the two things mounted.

    Nothing here names a credential, an environment variable of the host or the
    host network, and the only host directory is the sample, read-only.
    """
    return [
        "docker",
        "run",
        "--rm",
        "--init",
        "--name",
        name,
        "--pull",
        "never",
        "--log-driver",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--memory",
        limits.memory,
        "--memory-swap",
        limits.memory,
        "--cpus",
        limits.cpus,
        "--pids-limit",
        str(limits.processes),
        "--read-only",
        "--tmpfs",
        f"/tmp:rw,exec,nosuid,nodev,size={limits.temporary}",  # noqa: S108 - a tmpfs of the container
        "--mount",
        f"type=bind,source={_mountable(sample)},target=/sample,readonly",
        "--mount",
        f"type=volume,source={volume},target={WORK_MOUNT}",
        "--workdir",
        WORK_MOUNT,
    ]


def deps_command(
    *,
    image: str,
    name: str,
    sample: Path,
    volume: str,
    limits: Limits,
    driver: Sequence[str],
) -> list[str]:
    """The dependency run: a network, closed down by the entry script before the
    driver starts as the sample account."""
    command = run_arguments(name=name, sample=sample, volume=volume, limits=limits)
    command += ["--network", "bridge", "--user", "0:0"]
    for capability in DEPS_CAPABILITIES:
        command += ["--cap-add", capability]
    for setting in DEPS_SYSCTLS:
        command += ["--sysctl", setting]
    command += ["--tmpfs", "/run:rw,nosuid,nodev,noexec,size=1m"]
    return [*command, image, ENTRY, "python3", DRIVER, *driver]


def synth_command(
    *,
    image: str,
    name: str,
    sample: Path,
    volume: str,
    limits: Limits,
    driver: Sequence[str],
) -> list[str]:
    """The run that executes the sample: no network, no capability, not root."""
    command = run_arguments(name=name, sample=sample, volume=volume, limits=limits)
    command += ["--network", "none", "--user", SAMPLE_USER]
    return [*command, image, "python3", DRIVER, *driver]


def unit_commands(
    unit: Unit, repo: Repository, cache: Cache, image: str, limits: Limits
) -> tuple[list[str], list[str]]:
    """The two command lines for a unit that needs a container."""
    kind = DRIVER_KIND[unit.method]
    volume = volume_name(unit)
    token = volume.removeprefix("tc-corpus-")
    shared: dict[str, Any] = {
        "image": image,
        "sample": cache.worktree(repo),
        "volume": volume,
        "limits": limits,
    }
    deps = deps_command(
        name=f"tc-corpus-deps-{token}",
        driver=["deps", "--kind", kind, "--unit", unit.path],
        **shared,
    )
    synth = synth_command(
        name=f"tc-corpus-synth-{token}",
        driver=["synth", "--kind", kind, "--unit", unit.path],
        **shared,
    )
    return deps, synth


# -- Reading what a container wrote -------------------------------------------------------


class _OverLimit(Exception):  # noqa: N818 - control flow: a stream passed its limit
    pass


class _Capped:
    """A binary stream that fails once more than ``limit`` bytes have been read."""

    def __init__(self, stream: IO[bytes], limit: int) -> None:
        self.stream = stream
        self.limit = limit
        self.count = 0

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = self.limit + 1 - self.count
        chunk = self.stream.read(max(0, min(size, self.limit + 1 - self.count)))
        self.count += len(chunk)
        if self.count > self.limit:
            raise _OverLimit
        return chunk


class _Directory:
    """One directory of an extraction: where it is, the directories below it seen so far,
    and whether this extraction made it.

    A directory it made is empty, so no name in it is taken. One that was already there is
    listed once, the first time a name in it is asked about, and not again for each file.
    """

    __slots__ = ("path", "children", "made", "_names")

    def __init__(self, path: Path, *, made: bool) -> None:
        self.path = path
        self.children: dict[str, _Directory] = {}
        self.made = made
        self._names: frozenset[str] | None = None

    def holds(self, name: str) -> bool:
        """Whether ``name`` was in the directory before the extraction, as a link or
        anything else; a dangling link counts.

        The listing is a snapshot, taken once per directory: a link that a concurrent
        writer plants in the destination after it is not seen, as the directory cache
        already trusts a directory for the whole run. This check is only for a system
        without ``O_NOFOLLOW``; the tool is meant to run inside its Linux container,
        where that flag exists and the kernel refuses a link at the open itself.

        Names compare as the system compares them (``_fold``)."""
        if self.made:
            return False
        if self._names is None:
            self._names = frozenset(_fold(entry) for entry in os.listdir(self.path))
        return _fold(name) in self._names


_TRAILING_STRIPPED: bool = os.name == "nt"
"""Whether the system resolves a name with trailing dots or spaces to the name without
them (Windows, tested here as ``os.name == "nt"``: the module has no finer test)."""


def _fold(name: str) -> str:
    """``name`` as the file system compares it: case folded by ``normcase`` on Windows,
    and there without trailing dots and spaces, which it resolves away (``x.`` is ``x``)."""
    folded = os.path.normcase(name)
    return folded.rstrip(". ") if _TRAILING_STRIPPED else folded


class _Directories:
    """The directories of one extraction below ``base``, each checked or made once.

    Every directory is looked at with ``lstat`` the first time a member names it and
    remembered in a tree of its parts, so a member costs one step per part of its
    path and a deep tree is not checked again for every file in it.
    """

    def __init__(self, base: Path) -> None:
        self.root = _Directory(base, made=False)

    def make(self, parts: Sequence[str]) -> _Directory:
        """``base/parts...`` as real directories, refusing anything that is not one."""
        current = self.root
        for part in parts:
            node = current.children.get(part)
            if node is None:
                path = current.path / part
                made = False
                try:
                    status = os.lstat(path)
                except FileNotFoundError:
                    os.mkdir(path, 0o755)
                    made = True
                else:
                    if not stat.S_ISDIR(status.st_mode):
                        raise OSError(f"{part!r} is not a directory")
                node = current.children[part] = _Directory(path, made=made)
            current = node
        return current


def _member_parts(name: str) -> tuple[str, ...] | None:
    """The parts of a member's path below the output directory, or ``None`` when the
    member is left out: outside the directory, unsafe, unprintable, too deep or too long.

    A name that is not valid UTF-8 comes out of ``tarfile`` with lone surrogates, and
    ``is_safe_text`` refuses those as it refuses controls and bidirectional overrides.
    """
    parts = PurePosixPath(name).parts
    if not parts or parts[0] != VOLUME_OUTPUT or len(parts) == 1:
        return None
    relative = "/".join(parts[1:])
    if not common.is_safe_relative_path(relative) or relative == ".":
        return None
    if not common.is_safe_name(relative) or len(relative) > MAX_MEMBER_PATH:
        return None
    if len(parts) - 1 > MAX_MEMBER_DEPTH or any(len(part.encode()) > 255 for part in parts):
        return None
    return parts[1:]


_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
"""``O_NOFOLLOW`` where the system has it; 0 on Windows, where ``extract_output`` checks
for a link before it creates a file instead."""


def extract_output(stream: IO[bytes], destination: Path, limits: Limits) -> str | None:
    """Write the regular files of a tar stream of the output directory to ``destination``.

    The stream is what ``docker cp`` makes of the output directory in the work
    volume, and its names and contents are the container's. Only directories and
    regular files at safe relative paths are written, each new, through no link;
    links, devices, files over ``MAX_INPUT_BYTES``, names that are not printable text
    and paths of more than ``MAX_MEMBER_DEPTH`` parts are left out. Returns why the
    output was refused as a whole, or ``None``.
    """
    destination.mkdir(parents=True, exist_ok=True)
    capped = _Capped(stream, limits.output_bytes)
    directories = _Directories(destination)
    entries = 0
    try:
        with tarfile.open(fileobj=capped, mode="r|") as archive:  # type: ignore[call-overload]
            for member in archive:
                entries += 1
                if entries > limits.output_entries:
                    return f"the container's output holds more than {limits.output_entries} entries"
                parts = _member_parts(member.name)
                if parts is None:
                    continue
                if member.isdir():
                    directories.make(parts)
                elif member.isreg() and member.size <= MAX_INPUT_BYTES:
                    parent = directories.make(parts[:-1])
                    source = archive.extractfile(member)
                    if source is None:
                        continue
                    target_path = parent.path / parts[-1]
                    if not _NOFOLLOW and parent.holds(parts[-1]):
                        # Without O_NOFOLLOW (Windows), O_EXCL follows a dangling link
                        # and creates its target: anything already there is left alone.
                        # A directory is listed once, not each name looked up on its own
                        continue
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW
                    try:
                        descriptor = os.open(target_path, flags, 0o644)
                    except FileExistsError:
                        continue
                    with os.fdopen(descriptor, "wb") as target:
                        shutil.copyfileobj(source, target)
    except _OverLimit:
        return f"the container's output is larger than {limits.output_bytes} bytes"
    except tarfile.ReadError:
        if entries == 0 and capped.count == 0:
            return None  # nothing came: the container left no output directory
        return "the container's output could not be read (ReadError)"
    except (tarfile.TarError, OSError, EOFError, ValueError) as error:
        return f"the container's output could not be read ({type(error).__name__})"
    return None


def regular_file_inside(base: Path, relative: str, max_bytes: int) -> Path | None:
    """``base/relative`` when it is a regular file reached through no link, else ``None``.

    Nothing is read or handed to the scanner unless every part of its path, below
    ``base``, is a real directory or a real file.
    """
    if not common.is_safe_relative_path(relative) or relative == ".":
        return None
    current = base
    parts = PurePosixPath(relative).parts
    for index, part in enumerate(parts):
        current = current / part
        try:
            status = os.lstat(current)
        except OSError:
            return None
        last = index == len(parts) - 1
        if last and stat.S_ISREG(status.st_mode) and status.st_size <= max_bytes:
            return current
        if last or not stat.S_ISDIR(status.st_mode):
            return None
    return None


def read_container_outcome(output: Path) -> tuple[Any, str | None]:
    """The outcome a container left, as parsed JSON, and why it cannot be used.

    ``(None, None)`` means the container left no outcome file at all.
    """
    try:
        status = os.lstat(output / OUTCOME_FILE)
    except FileNotFoundError:
        return None, None
    except OSError as error:
        return None, f"the outcome file cannot be read ({type(error).__name__})"
    if not stat.S_ISREG(status.st_mode):
        return None, "the outcome is not a regular file"
    if status.st_size > MAX_OUTCOME_BYTES:
        return None, f"the outcome file is larger than {MAX_OUTCOME_BYTES} bytes"
    path = regular_file_inside(output, OUTCOME_FILE, MAX_OUTCOME_BYTES)
    if path is None:
        return None, "the outcome is not a regular file"
    try:
        descriptor = os.open(path, os.O_RDONLY | _NOFOLLOW)
        with os.fdopen(descriptor, "rb") as handle:
            text = handle.read(MAX_OUTCOME_BYTES + 1).decode("utf-8")
        # where the container's text enters: nothing unprintable goes further
        return common.safe_json(json.loads(text)), None
    except (OSError, ValueError, RecursionError) as error:
        return None, f"the outcome file is not JSON ({type(error).__name__})"


# What the driver may write, and how much of it.
_WRITTEN_STATES: Final[Mapping[str, tuple[str, ...]]] = {
    PHASE_DEPS: (common.STATE_SKIPPED, common.STATE_FAILED),
    PHASE_SYNTH: (common.STATE_SYNTHESIZED, common.STATE_SKIPPED, common.STATE_FAILED),
}
_WRITTEN_KEYS: Final = frozenset({"state", "inputs", "notes", "reason", "error", "tools"})
MAX_WRITTEN_TEXT: Final = 5000
MAX_WRITTEN_NOTES: Final = 30
MAX_WRITTEN_INPUTS: Final = 1000
MAX_WRITTEN_TOOLS: Final = 10


def _strings(value: Any, *, most: int, longest: int) -> bool:
    return (
        isinstance(value, list)
        and len(value) <= most
        and all(isinstance(item, str) and len(item) <= longest for item in value)
    )


def written_outcome_problem(written: Any, phase: str) -> str | None:
    """What is wrong with an outcome a container wrote in ``phase``, or ``None``.

    The shape is strict: an object with known keys only, a state that the phase can
    end in, lists of bounded strings, and the reason or error text that the state
    needs. The text returned names what is wrong and quotes nothing of the outcome.
    """
    if not isinstance(written, dict):
        return "it is not a JSON object"
    unknown = set(written) - _WRITTEN_KEYS
    if unknown:
        return f"it has {len(unknown)} key(s) the driver does not write"
    state = written.get("state")
    if state not in _WRITTEN_STATES[phase]:
        return f"its state is not one the {phase} phase ends in"
    if not _strings(written.get("inputs", []), most=MAX_WRITTEN_INPUTS, longest=1000):
        return "its inputs are not a list of paths"
    if not _strings(written.get("notes", []), most=MAX_WRITTEN_NOTES, longest=MAX_WRITTEN_TEXT):
        return "its notes are not a list of texts"
    tools = written.get("tools", {})
    if not (
        isinstance(tools, dict)
        and len(tools) <= MAX_WRITTEN_TOOLS
        and all(isinstance(key, str) and len(key) <= 40 for key in tools)
        and all(isinstance(value, str) and len(value) <= 200 for value in tools.values())
    ):
        return "its tools are not a map of names to versions"
    for name, needed in (("reason", common.STATE_SKIPPED), ("error", common.STATE_FAILED)):
        text = written.get(name)
        if state == needed:
            if not isinstance(text, str) or not text.strip() or len(text) > MAX_WRITTEN_TEXT:
                return f"a {state} outcome needs its {name} as a text"
        elif name in written:
            return f"a {state} outcome has no {name}"
    if state != common.STATE_SYNTHESIZED and written.get("inputs"):
        return f"a {state} outcome has no scanner input"
    return None


def final_outcome(
    written: Any,
    output: Path,
    fallback: str,
    *,
    phase: str = PHASE_SYNTH,
    problem: str | None = None,
) -> dict[str, Any]:
    """Check what a container wrote and return the outcome that is recorded.

    Whatever the container wrote, the result is one of the three states and has the
    shape the manifest needs, and a ``synthesized`` unit has at least one scanner
    input that is a real file. ``written`` is ``None`` when there is no outcome, and
    ``problem`` says why when one could not be read.
    """
    outcome: dict[str, Any] = {
        "state": common.STATE_FAILED,
        "date": common.utc_date(),
        "inputs": [],
    }
    if problem is None and written is not None:
        problem = written_outcome_problem(written, phase)
    if problem is not None:
        outcome["error"] = f"the container wrote an outcome that is not valid: {problem}"
        return outcome
    if written is None:
        outcome["error"] = one_line(fallback) or "the container left no outcome"
        return outcome
    notes = [one_line(note, 300) for note in written.get("notes", [])]
    notes = [note for note in notes if note][:10]
    if notes:
        outcome["notes"] = notes
    tools = written.get("tools")
    if tools:
        outcome["tools"] = {one_line(key, 40): one_line(value, 80) for key, value in tools.items()}
    state = written["state"]
    if state == common.STATE_SKIPPED:
        outcome["state"] = common.STATE_SKIPPED
        outcome["reason"] = one_line(written["reason"]) or "no reason was given"
    elif state == common.STATE_SYNTHESIZED:
        inputs = [
            f"{CONTAINER_OUTPUT}/{relative}"
            for relative in written.get("inputs", [])
            if regular_file_inside(output, relative, MAX_INPUT_BYTES)
        ]
        if inputs:
            outcome["state"] = common.STATE_SYNTHESIZED
            outcome["inputs"] = sorted(set(inputs))
        else:
            outcome["error"] = "the container reported success and left no scanner input"
    else:
        outcome["error"] = one_line(written["error"]) or one_line(fallback)
    return outcome


def failed_outcome(error: str) -> dict[str, Any]:
    return {"state": common.STATE_FAILED, "date": common.utc_date(), "inputs": [], "error": error}


# A line of a sample's source that a runtime printed in front of its error message,
# such as `throw new Error(` or `raise ValueError(`, as one " | " part of an error text.
_SOURCE_PART: Final = re.compile(
    r"(?:(?<=^)|(?<=: )|(?<=\| ))(?:throw new|raise|return|const|let|var|await) [^|]*\| "
)


def one_line(text: object, limit: int = 2000) -> str:
    """``text`` on one line, at most ``limit`` characters: what a manifest field holds.

    An error text says what failed and does not quote the sample: the line of source
    that a runtime prints in front of an exception is taken out.
    """
    printable = common.safe_text(str(text))
    plain = "".join(_PLAIN.get(char, char) for char in printable if not _is_pictograph(char))
    return _SOURCE_PART.sub("", " ".join(plain.split()))[:limit]


# Typographic characters that tools and samples print, as the plain ones a manifest holds.
_PLAIN: Final = {chr(0x2014): "-", chr(0x2013): "-", chr(0xAB): '"', chr(0xBB): '"'}


def _is_pictograph(char: str) -> bool:
    """Whether ``char`` is an emoji or a dingbat, which a recorded text never keeps."""
    code = ord(char)
    return (
        0x1F000 <= code <= 0x1FAFF
        or 0x2600 <= code <= 0x27BF
        or 0x2B00 <= code <= 0x2BFF
        or code in (0xFE0F, 0x200D)
    )


# -- Docker ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Finished:
    """How one container run ended. ``code`` is ``None`` when it was stopped."""

    code: int | None
    text: str
    timed_out: bool = False
    too_much_output: bool = False


class _Console:
    """Reads the console output of a process in a thread: the first and the last part
    are kept, and reading stops when more than ``limit`` bytes have come."""

    HEAD: Final = 64_000
    TAIL: Final = 192_000

    def __init__(self, stream: IO[bytes], limit: int) -> None:
        self.stream = stream
        self.limit = limit
        self.head = bytearray()
        self.tail = bytearray()
        self.count = 0
        self.over = False
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self) -> None:
        try:
            while True:
                chunk = self.stream.read(65536)
                if not chunk:
                    break
                self.count += len(chunk)
                room = self.HEAD - len(self.head)
                if room > 0:
                    self.head += chunk[:room]
                    chunk = chunk[room:]
                self.tail = (self.tail + chunk)[-self.TAIL :]
                if self.count > self.limit:
                    self.over = True
                    break
        except (OSError, ValueError):
            pass
        finally:
            self.done.set()

    def text(self) -> str:
        left_out = self.count - len(self.head) - len(self.tail)
        middle = f"\n[... {left_out} bytes left out ...]\n" if left_out > 0 else ""
        return self.head.decode("utf-8", "replace") + middle + self.tail.decode("utf-8", "replace")


class Docker:
    """The few things this script asks of the container runtime.

    Every command except ``build`` runs with ``--config`` set to an empty directory, so
    that nothing of the client configuration reaches a container (the client injects
    the proxy settings of its configuration into every container it starts), and with
    ``--host`` set to the endpoint of the current context, which an empty configuration
    would not know.
    """

    def __init__(self, config: Path, *, verbose: bool = False) -> None:
        self.config = config
        self.verbose = verbose
        self._host: str | None = None

    def _plain(self, command: Sequence[str], timeout: int) -> subprocess.CompletedProcess[bytes]:
        """Run a docker command whose output comes from the daemon, not a container.

        Raises:
            CorpusError: when docker cannot be started or does not answer in time.
        """
        if self.verbose:
            print("  $ " + " ".join(command), file=sys.stderr)
        try:
            return subprocess.run(  # noqa: S603 - docker with an argument list, no shell
                list(command),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise CorpusError(
                f"the container runtime is not usable ({error}); "
                "sample code is never run on the host"
            ) from error

    def host(self) -> str:
        """The endpoint of the current docker context, read with the user's configuration."""
        if self._host is None:
            format_ = "{{.Endpoints.docker.Host}}"
            done = self._plain(["docker", "context", "inspect", "--format", format_], 60)
            host = done.stdout.decode("utf-8", "replace").strip()
            if done.returncode != 0 or not re.fullmatch(r"(unix|tcp|npipe|ssh)://\S+", host):
                text = done.stderr.decode("utf-8", "replace").strip()
                raise CorpusError(
                    f"the docker endpoint cannot be found ({common.tail(text, 300)}); "
                    "nothing was run, and sample code is never run on the host"
                )
            self._host = host
        return self._host

    def client(self) -> list[str]:
        """``docker`` with an empty configuration and the endpoint named."""
        self.config.mkdir(parents=True, exist_ok=True)
        for leftover in self.config.iterdir():
            # the configuration directory holds nothing, ever
            if leftover.is_dir() and not leftover.is_symlink():
                shutil.rmtree(leftover)
            else:
                leftover.unlink()
        self.config.chmod(0o700)
        return ["docker", "--config", str(self.config), "--host", self.host()]

    def command(self, words: Sequence[str]) -> list[str]:
        if not words or words[0] != "docker":
            raise CorpusError(f"not a docker command: {list(words)[:2]}")
        return [*self.client(), *words[1:]]

    def _run(self, words: Sequence[str], timeout: int) -> subprocess.CompletedProcess[bytes]:
        return self._plain(self.command(words), timeout)

    def require(self) -> str:
        """The server version, or an error that says no sample code was run."""
        done = self._run(["docker", "version", "--format", "{{.Server.Version}}"], 60)
        if done.returncode != 0:
            text = done.stderr.decode("utf-8", "replace").strip()
            raise CorpusError(
                f"the container runtime is not usable ({common.tail(text, 300)}); "
                "nothing was run, and sample code is never run on the host"
            )
        return done.stdout.decode().strip()

    def image_id(self, tag: str) -> str | None:
        """The id of the image ``tag`` names, or ``None`` when it is not built."""
        done = self._run(["docker", "image", "inspect", "--format", "{{.Id}}", tag], 60)
        text = done.stdout.decode("utf-8", "replace").strip()
        return text if done.returncode == 0 and text.startswith("sha256:") else None

    def build(self, tag: str) -> None:
        # The build runs the Dockerfile of this project only. It keeps the client
        # configuration, where the build plugin is found.
        done = subprocess.run(  # noqa: S603 - docker with an argument list, no shell
            build_command(tag), stdin=subprocess.DEVNULL, check=False
        )
        if done.returncode != 0:
            raise CorpusError("docker build failed")

    def remove_volume(self, name: str) -> None:
        self._run(["docker", "volume", "rm", "--force", name], 120)

    def remove_container(self, name: str) -> None:
        with contextlib.suppress(CorpusError):
            self._run(["docker", "rm", "--force", name], 60)

    def remove_stale(self) -> None:
        """Remove the holders and volumes a killed run left behind."""
        for listing, remove in (
            (["docker", "ps", "--all", "--format", "{{.Names}}"], self.remove_container),
            (["docker", "volume", "ls", "--format", "{{.Name}}"], self.remove_volume),
        ):
            done = self._run(listing, 60)
            for name in done.stdout.decode("utf-8", "replace").split():
                if name.startswith("tc-corpus-"):
                    remove(name)

    @contextlib.contextmanager
    def work_volume(self, volume: str, image: str, limits: Limits) -> Iterator[str]:
        """A fresh tmpfs work volume and its holder, removed afterwards whatever happens.

        Yields the name of the holder, which output is copied out of.
        """
        holder = holder_name(volume)
        self.remove_container(holder)
        self.remove_volume(volume)
        try:
            done = self._run(volume_create_command(volume, limits), 120)
            if done.returncode != 0:
                raise CorpusError("docker volume create failed: " + done.stderr.decode()[-300:])
            done = self._run(holder_command(image=image, name=holder, volume=volume), 120)
            if done.returncode != 0:
                raise CorpusError(
                    "the holder of the work volume did not start: " + done.stderr.decode()[-300:]
                )
            yield holder
        finally:
            self.remove_container(holder)
            self.remove_volume(volume)

    @staticmethod
    def _start(words: Sequence[str], stderr: int) -> subprocess.Popen[bytes]:
        try:
            return subprocess.Popen(  # noqa: S603 - docker with an argument list, no shell
                list(words), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=stderr
            )
        except OSError as error:
            raise CorpusError(
                f"the container runtime is not usable ({error}); "
                "sample code is never run on the host"
            ) from error

    def run(self, command: Sequence[str], timeout: int, console_bytes: int) -> Finished:
        """Run one container to its end, reading at most ``console_bytes`` of its output.

        A container that runs out of time or writes more than that is stopped.
        """
        name = command[command.index("--name") + 1]
        words = self.command(command)
        if self.verbose:
            print("  $ " + " ".join(words), file=sys.stderr)
        process = self._start(words, subprocess.STDOUT)
        try:
            if process.stdout is None:
                raise CorpusError("the output of the container was not piped")
            console = _Console(process.stdout, console_bytes)
            ended = console.done.wait(timeout)
            if not ended or console.over:
                self.remove_container(name)
                process.kill()
                process.wait(60)
                console.thread.join(10)
                return Finished(None, console.text(), not ended, console.over)
            code = process.wait(max(1, timeout))
            console.thread.join(10)
            return Finished(code, console.text())
        except subprocess.TimeoutExpired:
            self.remove_container(name)
            process.kill()
            return Finished(None, "", timed_out=True)
        except BaseException:
            # interrupted: the container must not outlive this script
            self.remove_container(name)
            process.kill()
            raise

    def copy_out(self, holder: str, destination: Path, limits: Limits) -> str | None:
        """Copy the output directory of the work volume to ``destination``, within the
        limits. Returns why it was refused, or ``None``; a missing directory leaves
        ``destination`` empty."""
        if destination.exists():
            shutil.rmtree(destination)
        destination.mkdir(parents=True)
        process = self._start(self.command(copy_out_command(holder)), subprocess.DEVNULL)
        timer = threading.Timer(300, process.kill)
        timer.start()
        try:
            if process.stdout is None:
                raise CorpusError("the output of the copy was not piped")
            problem = extract_output(process.stdout, destination, limits)
        finally:
            timer.cancel()
            process.kill()
            process.wait(60)
        return problem


# -- Synthesis ---------------------------------------------------------------------------------


def write_outcome(cache: Cache, unit: Unit, outcome: Mapping[str, Any]) -> dict[str, Any]:
    """Record ``outcome`` in the cache and return what was recorded.

    An outcome that the manifest would refuse, or that holds text that could not be
    written or printed, is never cached: a failed outcome that says so is recorded in
    its place, so that no later run or ``record`` can trip over it.
    """
    recorded = dict(outcome)
    if recorded_outcome_errors(recorded, unit):
        recorded = failed_outcome("the runner made an outcome that is not valid for this unit")
        image = (outcome.get("tools") or {}).get("image") if isinstance(outcome, dict) else None
        if isinstance(image, str) and common.is_safe_text(image):
            recorded["tools"] = {"image": image}
    directory = cache.output(unit)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / OUTCOME_FILE
    if path.is_symlink():
        path.unlink()
    path.write_text(
        json.dumps(recorded, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    return recorded


@functools.lru_cache(maxsize=1)
def _schema() -> dict[str, Any]:
    return common.load_schema()


def recorded_outcome_errors(outcome: Any, unit: Unit) -> list[str]:
    """What keeps an outcome in the cache from going into the manifest as it is."""
    schema = _schema()
    errors = common.schema_errors(outcome, schema["$defs"]["outcome"], root=schema)
    if errors:
        return errors
    return common.outcome_errors(outcome, unit.method)


def cached_outcome(cache: Cache, unit: Unit) -> dict[str, Any] | None:
    """The outcome this script recorded for a unit in the cache, if it is a valid one."""
    path = cache.output(unit) / OUTCOME_FILE
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_OUTCOME_BYTES:
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    if recorded_outcome_errors(loaded, unit):
        return None
    return loaded  # type: ignore[no-any-return]


def as_is_outcome(unit: Unit, repo: Repository, cache: Cache) -> dict[str, Any]:
    """A template is scanner input unchanged, when the clone holds it as a real file."""
    outcome: dict[str, Any] = {"state": common.STATE_AS_IS, "date": common.utc_date()}
    if regular_file_inside(cache.worktree(repo), unit.path, MAX_INPUT_BYTES) is None:
        outcome.update(
            state=common.STATE_FAILED,
            inputs=[],
            error="the clone holds no regular file at this path: run corpus_fetch.py",
        )
    else:
        outcome["inputs"] = [unit.path]
    return outcome


_FULL: Final = re.compile(r"No space left on device|ENOSPC|Disk quota exceeded")


def phase_outcome(
    phase: str, finished: Finished, copied: str | None, output: Path, limits: Limits
) -> dict[str, Any] | None:
    """The outcome of a unit after one phase, or ``None`` when the next phase is due.

    ``copied`` is why the output could not be copied out, if it could not.
    """
    if finished.too_much_output:
        return failed_outcome(
            f"the container wrote more than {limits.console_bytes} bytes to its console "
            f"in the {phase} phase and was stopped"
        )
    if finished.timed_out or finished.code is None:
        seconds = limits.deps_seconds if phase == PHASE_DEPS else limits.synth_seconds
        return failed_outcome(f"timed out after {seconds} s in the {phase} phase")
    if copied is not None:
        return failed_outcome(f"{copied} after the {phase} phase")
    if finished.code != 0:
        why = "out of memory or killed" if finished.code == 137 else finished.text.strip()
        return failed_outcome(
            f"the container ended with exit code {finished.code} in the {phase} phase: "
            + one_line(common.tail(why, 300))
        )
    written, problem = read_container_outcome(output)
    if written is None and problem is None:
        if phase == PHASE_DEPS:
            return None
        return failed_outcome("the container left no outcome")
    outcome = final_outcome(
        written, output, "the container left no outcome", phase=phase, problem=problem
    )
    if outcome["state"] == common.STATE_FAILED and _FULL.search(outcome["error"]):
        outcome["error"] = one_line(f"the work volume of {limits.work} is full: {outcome['error']}")
    return outcome


def synthesize_unit(
    unit: Unit, repo: Repository, cache: Cache, docker: Docker, image: str, limits: Limits
) -> dict[str, Any]:
    """Bring one unit to its one state and record it in the cache.

    Raises:
        CorpusError: when the container runtime fails, which says nothing about the
            unit; then no outcome is recorded.
    """
    if unit.method == common.METHOD_AS_IS:
        return write_outcome(cache, unit, as_is_outcome(unit, repo, cache))

    directory = cache.output(unit)
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True)
    output = directory / CONTAINER_OUTPUT
    if not cache.worktree(repo).is_dir():
        missing = failed_outcome("the repository is not in the cache: run corpus_fetch.py")
        return write_outcome(cache, unit, missing)

    deps, synth = unit_commands(unit, repo, cache, image, limits)
    log = []
    result: dict[str, Any] | None = None
    with docker.work_volume(volume_name(unit), image, limits) as holder:
        for phase, command, seconds in (
            (PHASE_DEPS, deps, limits.deps_seconds),
            (PHASE_SYNTH, synth, limits.synth_seconds),
        ):
            finished = docker.run(command, seconds, limits.console_bytes)
            log.append(f"== {phase} phase, exit {finished.code}\n{finished.text}")
            if finished.code == 125:
                raise CorpusError(
                    f"docker could not start the {phase} container: "
                    + one_line(common.tail(finished.text.strip(), 300))
                )
            try:
                copied = docker.copy_out(holder, output, limits)
                result = phase_outcome(phase, finished, copied, output, limits)
            except CorpusError:
                raise
            except Exception as error:  # noqa: BLE001 - one unit never stops the run
                result = failed_outcome(
                    f"what the container wrote could not be read ({type(error).__name__})"
                )
            if result is not None:
                break
    outcome = result or failed_outcome("the container left no outcome")
    outcome.setdefault("tools", {})["image"] = image
    # the console of the container, kept for reading: printable, like every text it gave
    (directory / "docker.log").write_text(
        common.safe_text("\n".join(log)), encoding="utf-8", newline="\n"
    )
    return write_outcome(cache, unit, outcome)


@contextlib.contextmanager
def single_run(cache: Cache) -> Iterator[None]:
    """One synthesis at a time on a cache: one container at a time on the machine."""
    cache.root.mkdir(parents=True, exist_ok=True)
    path = cache.root / "synthesize.lock"
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        try:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except ImportError:  # pragma: no cover - no fcntl on Windows
            pass
        except OSError as error:
            raise CorpusError("another corpus_synthesize.py run holds the cache") from error
        yield


def select_units(manifest: Manifest, only: Sequence[str], kinds: Sequence[str]) -> list[Unit]:
    """The units named by ``--only`` (a repository, or ``repository:unit id``) and
    ``--kind``; all of them when neither is given."""
    chosen = []
    for unit in manifest.units():
        if kinds and unit.kind not in kinds:
            continue
        if only and not any(name in (unit.repository, unit.key) for name in only):
            continue
        chosen.append(unit)
    if only and not chosen:
        raise CorpusError(f"no unit of the manifest matches {list(only)}")
    return chosen


# -- The self-test record ----------------------------------------------------------------------


def selftest_record(cache: Cache) -> dict[str, Any]:
    path = cache.root / SELFTEST_RECORD
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def record_selftest(cache: Cache, tag: str, image_id: str, passed: bool) -> None:
    """Write down whether the self-test passed for this tag and image id."""
    record = selftest_record(cache)
    if passed:
        record[tag] = {"image_id": image_id, "date": common.utc_date()}
    else:
        record.pop(tag, None)
    cache.root.mkdir(parents=True, exist_ok=True)
    (cache.root / SELFTEST_RECORD).write_text(
        json.dumps(record, indent=2) + "\n", "utf-8", newline="\n"
    )


def require_selftest(cache: Cache, docker: Docker, tag: str) -> None:
    """Refuse an image that is not built, or for which the self-test has not passed.

    Raises:
        CorpusError: naming what to run first.
    """
    image_id = docker.image_id(tag)
    if image_id is None:
        raise CorpusError(f"the image {tag} is not built: run `corpus_synthesize.py build`")
    passed = selftest_record(cache).get(tag)
    if not isinstance(passed, dict) or passed.get("image_id") != image_id:
        raise CorpusError(
            f"the self-test has not passed for {tag} ({image_id[:19]}): "
            "run `corpus_synthesize.py selftest` first"
        )


def run_units(
    manifest: Manifest,
    cache: Cache,
    units: Sequence[Unit],
    *,
    limits: Limits,
    force: bool,
    retry_failed: bool,
    verbose: bool,
    docker: Docker | None = None,
) -> dict[str, int]:
    docker = docker or Docker(cache.root / CLIENT_CONFIG, verbose=verbose)
    image = image_tag()
    needs_container = any(unit.method != common.METHOD_AS_IS for unit in units)
    if needs_container:
        docker.require()
        require_selftest(cache, docker, image)
    counts: dict[str, int] = {}
    with single_run(cache):
        if needs_container:
            docker.remove_stale()
        for index, unit in enumerate(units, 1):
            before = cached_outcome(cache, unit)
            redo = force or (
                retry_failed and before is not None and before["state"] == common.STATE_FAILED
            )
            started = time.monotonic()
            if before is not None and not redo:
                outcome, how = before, "kept"
            else:
                repo = manifest.repository(unit.repository)
                try:
                    outcome = synthesize_unit(unit, repo, cache, docker, image, limits)
                except CorpusError:
                    raise
                except Exception as error:  # noqa: BLE001 - one unit never stops the run
                    outcome = failed_outcome(
                        f"the runner failed on this unit ({type(error).__name__})"
                    )
                    outcome["tools"] = {"image": image}
                    outcome = write_outcome(cache, unit, outcome)
                how = f"{time.monotonic() - started:.0f}s"
            counts[outcome["state"]] = counts.get(outcome["state"], 0) + 1
            why = outcome.get("reason") or outcome.get("error") or ""
            print(
                f"[{index}/{len(units)}] {outcome['state']:11} {how:>5}  {unit.key}"
                + (f"\n      {common.tail(why, 200)}" if why else ""),
                flush=True,
            )
    return counts


def record(manifest: Manifest, cache: Cache) -> tuple[int, int]:
    """Copy the outcomes in the cache into the manifest file; return how many units
    have one and how many do not."""
    data = json.loads(json.dumps(manifest.data))
    have = missing = 0
    by_key = {unit.key: unit for unit in manifest.units()}
    for repo in data["repositories"]:
        for entry in repo["units"]:
            outcome = cached_outcome(cache, by_key[f"{repo['id']}:{entry['id']}"])
            if outcome is None:
                missing += 1
                continue
            have += 1
            entry["outcome"] = recorded_form(outcome)
    checked = common.parse_manifest(data, manifest.path)
    manifest.path.write_text(common.render_manifest(checked.data), encoding="utf-8", newline="\n")
    return have, missing


def recorded_form(outcome: Mapping[str, Any]) -> dict[str, Any]:
    """An outcome as the manifest holds it: every text that came from a container is
    one short line, whatever the cache held."""
    entry: dict[str, Any] = {
        key: outcome[key] for key in ("state", "date", "inputs") if key in outcome
    }
    for key in ("reason", "error"):
        if key in outcome:
            entry[key] = one_line(outcome[key]) or "no text was given"
    if "notes" in outcome:
        notes = [one_line(note, 300) for note in outcome["notes"]]
        entry["notes"] = [note for note in notes if note][:10]
    if "tools" in outcome:
        entry["tools"] = {
            one_line(key, 40): one_line(value, 200) for key, value in outcome["tools"].items()
        }
    return entry


def status(manifest: Manifest, cache: Cache) -> str:
    image = image_tag()
    table: dict[str, dict[str, int]] = {}
    other_image = 0
    for unit in manifest.units():
        outcome = cached_outcome(cache, unit)
        state = outcome["state"] if outcome else "no outcome"
        table.setdefault(unit.kind, {}).setdefault(state, 0)
        table[unit.kind][state] += 1
        made_by = (outcome or {}).get("tools", {}).get("image")
        if made_by is not None and made_by != image:
            other_image += 1
    states = [*common.STATES, "no outcome"]
    lines = [f"{'kind':26}" + "".join(f"{state:>13}" for state in states)]
    for kind in sorted(table):
        lines.append(f"{kind:26}" + "".join(f"{table[kind].get(state, 0):>13}" for state in states))
    if other_image:
        lines.append(f"{other_image} outcomes were made by an image other than {image}")
    return "\n".join(lines)


def selftest(cache: Cache, docker: Docker, image: str, limits: Limits) -> bool:
    """Run the driver's self-test in both configurations and print what it found."""
    base = cache.root / "selftest"
    shutil.rmtree(base, ignore_errors=True)
    sample = base / "sample"
    sample.mkdir(parents=True)
    shared: dict[str, Any] = {"image": image, "sample": sample, "limits": limits}
    volume = "tc-corpus-selftest"
    passed = True
    work_bytes = str(_bytes(limits.work))
    try:
        with docker.work_volume(volume, image, limits) as holder:
            for phase, command in (
                (
                    "dependency phase (network closed down to DNS and public TCP 443)",
                    deps_command(
                        name="tc-corpus-selftest-deps",
                        volume=volume,
                        driver=["selftest", "--expect-network", "--work-bytes", work_bytes],
                        **shared,
                    ),
                ),
                (
                    "synthesis phase (no network)",
                    synth_command(
                        name="tc-corpus-selftest-synth",
                        volume=volume,
                        driver=["selftest", "--work-bytes", work_bytes],
                        **shared,
                    ),
                ),
            ):
                finished = docker.run(command, 180, limits.console_bytes)
                print(f"== {phase}: exit {finished.code}")
                text = finished.text
                try:
                    result = json.loads(text[text.index("{") :])
                    checks = dict(result["checks"])
                except (ValueError, KeyError, TypeError):
                    print(common.tail(text, 1000))
                    passed = False
                    continue
                for name, good in checks.items():
                    print(f"   {'ok  ' if good is True else 'FAIL'}  {name}")
                passed = passed and result.get("passed") is True and finished.code == 0
            # what the host reads back: a regular file is copied, a link is not
            output = base / "out"
            copied = docker.copy_out(holder, output, limits)
            reads = copied is None and (
                regular_file_inside(output, "selftest/regular.txt", 100) is not None
                and not os.path.lexists(output / "selftest" / "link")
            )
            print(f"   {'ok  ' if reads else 'FAIL'}  the host copies regular files only")
            passed = passed and reads
    finally:
        shutil.rmtree(base, ignore_errors=True)
    return passed


def _bytes(size: str) -> int:
    """``4g``, ``512m`` or a number of bytes, as bytes."""
    match = re.fullmatch(r"(\d+)([kmg]?)", size.strip().lower())
    if match is None:
        raise CorpusError(f"{size!r} is not a size")
    return int(match.group(1)) * int(1024 ** " kmg".index(match.group(2) or " "))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--manifest", type=Path, default=common.MANIFEST_PATH)
    parser.add_argument("--cache", help=f"cache directory (default: {common.DEFAULT_CACHE})")
    parser.add_argument("--verbose", action="store_true")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("build", help="build the tool image")
    commands.add_parser("selftest", help="check the isolation of both phases from the inside")
    run = commands.add_parser("run", help="bring every unit without an outcome to its state")
    run.add_argument("--only", action="append", default=[], metavar="OWNER/NAME[:UNIT_ID]")
    run.add_argument("--kind", action="append", default=[], choices=sorted(common.METHOD_OF_KIND))
    run.add_argument("--force", action="store_true", help="redo units that have an outcome")
    run.add_argument("--retry-failed", action="store_true", help="redo units that failed")
    run.add_argument("--deps-seconds", type=int, default=Limits.deps_seconds)
    run.add_argument("--synth-seconds", type=int, default=Limits.synth_seconds)
    commands.add_parser("record", help="write the outcomes in the cache to the manifest")
    commands.add_parser("status", help="count outcomes by kind and state")
    show = commands.add_parser("commands", help="print the container command lines of a unit")
    show.add_argument("unit", metavar="OWNER/NAME:UNIT_ID")
    arguments = parser.parse_args(argv)

    def interrupted(_number: int, _frame: object) -> None:
        raise KeyboardInterrupt

    # a terminated run stops its container and removes its volume, like an interrupted one
    signal.signal(signal.SIGTERM, interrupted)
    try:
        manifest = common.load_manifest(arguments.manifest)
        cache = common.cache_from(arguments.cache)
        docker = Docker(cache.root / CLIENT_CONFIG, verbose=arguments.verbose)
        image = image_tag()
        if arguments.command == "build":
            docker.require()
            docker.build(image)
            print(f"built {image}")
        elif arguments.command == "selftest":
            docker.require()
            image_id = docker.image_id(image)
            if image_id is None:
                raise CorpusError(f"the image {image} is not built: run `build` first")
            with single_run(cache):
                passed = selftest(cache, docker, image, Limits())
            record_selftest(cache, image, image_id, passed)
            print(f"self-test {'passed' if passed else 'FAILED'} for {image} ({image_id[:19]})")
            return 0 if passed else 1
        elif arguments.command == "run":
            limits = Limits(
                deps_seconds=arguments.deps_seconds, synth_seconds=arguments.synth_seconds
            )
            counts = run_units(
                manifest,
                cache,
                select_units(manifest, arguments.only, arguments.kind),
                limits=limits,
                force=arguments.force,
                retry_failed=arguments.retry_failed,
                verbose=arguments.verbose,
                docker=docker,
            )
            print(", ".join(f"{count} {state}" for state, count in sorted(counts.items())))
        elif arguments.command == "record":
            have, missing = record(manifest, cache)
            print(f"{have} outcomes written to {manifest.path.name}, {missing} units have none")
            return 1 if missing else 0
        elif arguments.command == "status":
            print(status(manifest, cache))
        elif arguments.command == "commands":
            (unit,) = select_units(manifest, [arguments.unit], [])
            if unit.method == common.METHOD_AS_IS:
                print("a template is scanned as it is: no container is started")
            else:
                repo = manifest.repository(unit.repository)
                limits = Limits()
                volume = volume_name(unit)
                for command in (
                    volume_create_command(volume, limits),
                    holder_command(image=image, name=holder_name(volume), volume=volume),
                    *unit_commands(unit, repo, cache, image, limits),
                    copy_out_command(holder_name(volume)),
                ):
                    print(" ".join(docker.command(command)))
    except CorpusError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted: the container was stopped; run again to continue", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())

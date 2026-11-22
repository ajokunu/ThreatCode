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

- two ``docker run`` per unit, one after the other, sharing one named volume;
- the ``deps`` run installs dependencies. Its network reaches DNS and TCP 443 on
  public addresses and nothing else: the entry script closes it down as root and then
  drops root and every capability before any tool starts (``container/entry.sh``);
- the ``synth`` run executes the sample with ``--network none``;
- the only host directories mounted are the clone of the one repository, read-only,
  and the output directory of the one unit. No credential, no AWS configuration, no
  environment variable of the host and no Docker socket is passed in;
- every run has a memory, CPU, process and time limit, a read-only root file system
  and no capability.

Every unit ends in exactly one state, written to ``outcome.json`` in its output
directory: ``as_is``, ``synthesized``, ``skipped`` with a reason, or ``failed`` with the
error text. ``record`` copies the outcomes into the manifest.

This script starts ``docker`` and nothing else. What a container wrote is read back
as untrusted data: no link is followed and only regular files inside the output
directory are accepted.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Final

import corpus_common as common
from corpus_common import Cache, CorpusError, Manifest, Repository, Unit

CONTAINER_DIR: Final = common.CORPUS_DIR / "container"
IMAGE_REPOSITORY: Final = "threatcode-corpus-synth"
IMAGE_FILES: Final = ("Dockerfile", "entry.sh", "unit_driver.py", "docker-stub.sh")
DRIVER: Final = "/opt/threatcode-corpus/unit_driver.py"
ENTRY: Final = "/opt/threatcode-corpus/entry.sh"

# The account sample code runs as inside the container (see the Dockerfile).
SAMPLE_USER: Final = "10001:10001"
# What the entry script of the dependency phase needs to close the network down and
# then drop to the sample account. It gives all of them up before any tool starts.
DEPS_CAPABILITIES: Final = ("NET_ADMIN", "SETUID", "SETGID", "SETPCAP")

# The directory of a unit's output that a container can write to.
CONTAINER_OUTPUT: Final = "synth"
OUTCOME_FILE: Final = "outcome.json"
MAX_OUTCOME_BYTES: Final = 200_000
MAX_INPUT_BYTES: Final = 100_000_000

DRIVER_KIND: Final[Mapping[str, str]] = {
    common.METHOD_CDK: "cdk",
    common.METHOD_TERRAFORM: "terraform",
}


@dataclass(frozen=True)
class Limits:
    """What one container run may use."""

    memory: str = "4g"
    cpus: str = "4"
    processes: int = 2048
    temporary: str = "2g"
    deps_seconds: int = 900
    synth_seconds: int = 600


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


def _mountable(path: Path) -> str:
    text = str(path)
    if "," in text or "\n" in text or not path.is_absolute():
        raise CorpusError(f"{text!r} cannot be mounted: use a cache path without a comma")
    return text


def run_arguments(
    *, name: str, sample: Path, output: Path, volume: str, limits: Limits
) -> list[str]:
    """What both runs of a unit share: the limits, and the three things mounted.

    Nothing here names a credential, an environment variable of the host or the
    host network.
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
        f"/tmp:rw,exec,nosuid,nodev,size={limits.temporary}",
        "--mount",
        f"type=bind,source={_mountable(sample)},target=/sample,readonly",
        "--mount",
        f"type=bind,source={_mountable(output)},target=/out",
        "--mount",
        f"type=volume,source={volume},target=/work",
        "--workdir",
        "/work",
    ]


def deps_command(
    *,
    image: str,
    name: str,
    sample: Path,
    output: Path,
    volume: str,
    limits: Limits,
    driver: Sequence[str],
) -> list[str]:
    """The dependency run: a network, closed down by the entry script before the
    driver starts as the sample account."""
    command = run_arguments(name=name, sample=sample, output=output, volume=volume, limits=limits)
    command += ["--network", "bridge", "--user", "0:0"]
    for capability in DEPS_CAPABILITIES:
        command += ["--cap-add", capability]
    command += ["--tmpfs", "/run:rw,nosuid,nodev,noexec,size=1m"]
    return [*command, image, ENTRY, "python3", DRIVER, *driver]


def synth_command(
    *,
    image: str,
    name: str,
    sample: Path,
    output: Path,
    volume: str,
    limits: Limits,
    driver: Sequence[str],
) -> list[str]:
    """The run that executes the sample: no network, no capability, not root."""
    command = run_arguments(name=name, sample=sample, output=output, volume=volume, limits=limits)
    command += ["--network", "none", "--user", SAMPLE_USER]
    return [*command, image, "python3", DRIVER, *driver]


def unit_commands(
    unit: Unit, repo: Repository, cache: Cache, image: str, limits: Limits
) -> tuple[list[str], list[str]]:
    """The two command lines for a unit that needs a container."""
    kind = DRIVER_KIND[unit.method]
    shared = {
        "image": image,
        "sample": cache.worktree(repo),
        "output": cache.output(unit) / CONTAINER_OUTPUT,
        "volume": volume_name(unit),
        "limits": limits,
    }
    token = volume_name(unit).removeprefix("tc-corpus-")
    deps = deps_command(
        name=f"tc-corpus-deps-{token}",
        driver=["deps", "--kind", kind, "--unit", unit.path],
        **shared,  # type: ignore[arg-type]
    )
    synth = synth_command(
        name=f"tc-corpus-synth-{token}",
        driver=["synth", "--kind", kind, "--unit", unit.path],
        **shared,  # type: ignore[arg-type]
    )
    return deps, synth


# -- Reading what a container wrote -------------------------------------------------------


def regular_file_inside(base: Path, relative: str, max_bytes: int) -> Path | None:
    """``base/relative`` when it is a regular file reached through no link, else ``None``.

    A container can write anything into its output directory, a link to a file of the
    host included. Nothing is read or handed to the scanner unless every part of its
    path, below ``base``, is a real directory or a real file.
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


def read_container_outcome(output: Path) -> dict[str, Any] | None:
    """The outcome a container left, or ``None`` when it left none that can be read."""
    path = regular_file_inside(output, OUTCOME_FILE, MAX_OUTCOME_BYTES)
    if path is None:
        return None
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as handle:
            loaded = json.loads(handle.read(MAX_OUTCOME_BYTES + 1).decode("utf-8"))
    except (OSError, ValueError):
        return None
    return loaded if isinstance(loaded, dict) else None


def final_outcome(written: Mapping[str, Any] | None, output: Path, fallback: str) -> dict[str, Any]:
    """Check what a container wrote and return the outcome that is recorded.

    Whatever the container wrote, the result is one of the three states, and a
    ``synthesized`` unit has at least one scanner input that is a real file.
    """
    outcome: dict[str, Any] = {
        "state": common.STATE_FAILED,
        "date": common.utc_date(),
        "inputs": [],
    }
    if written is None:
        outcome["error"] = one_line(fallback)
        return outcome
    state = written.get("state")
    notes = [one_line(note, 300) for note in written.get("notes", []) if isinstance(note, str)]
    notes = [note for note in notes if note][:10]
    if notes:
        outcome["notes"] = notes
    tools = written.get("tools")
    if isinstance(tools, dict):
        outcome["tools"] = {str(key)[:40]: str(value)[:80] for key, value in tools.items()}
    if state == common.STATE_SKIPPED:
        outcome["state"] = common.STATE_SKIPPED
        outcome["reason"] = one_line(written.get("reason") or "no reason was given")
    elif state == common.STATE_SYNTHESIZED:
        inputs = []
        for relative in written.get("inputs", []):
            if isinstance(relative, str) and regular_file_inside(output, relative, MAX_INPUT_BYTES):
                inputs.append(f"{CONTAINER_OUTPUT}/{relative}")
        if inputs:
            outcome["state"] = common.STATE_SYNTHESIZED
            outcome["inputs"] = sorted(set(inputs))
        else:
            outcome["error"] = "the container reported success and left no scanner input"
    else:
        outcome["error"] = one_line(written.get("error") or fallback)
    return outcome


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
    plain = "".join(_PLAIN.get(char, char) for char in str(text) if not _is_pictograph(char))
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


class Docker:
    """The few things this script asks of the container runtime."""

    def __init__(self, *, verbose: bool = False) -> None:
        self.verbose = verbose

    def _run(self, command: Sequence[str], timeout: int) -> subprocess.CompletedProcess[bytes]:
        if self.verbose:
            print("  $ " + " ".join(command), file=sys.stderr)
        return subprocess.run(
            list(command),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )

    def require(self) -> str:
        """The server version, or an error that says no sample code was run."""
        try:
            done = self._run(["docker", "version", "--format", "{{.Server.Version}}"], 60)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise CorpusError(
                f"the container runtime is not usable ({error}); nothing was run, "
                "and sample code is never run on the host"
            ) from error
        if done.returncode != 0:
            text = done.stderr.decode("utf-8", "replace").strip()
            raise CorpusError(
                f"the container runtime is not usable ({common.tail(text, 300)}); "
                "nothing was run, and sample code is never run on the host"
            )
        return done.stdout.decode().strip()

    def has_image(self, tag: str) -> bool:
        return self._run(["docker", "image", "inspect", tag], 60).returncode == 0

    def build(self, tag: str) -> None:
        done = subprocess.run(build_command(tag), stdin=subprocess.DEVNULL, check=False)
        if done.returncode != 0:
            raise CorpusError("docker build failed")

    def volume(self, name: str, *, create: bool) -> None:
        self._run(["docker", "volume", "rm", "--force", name], 120)
        if create:
            done = self._run(["docker", "volume", "create", name], 120)
            if done.returncode != 0:
                raise CorpusError("docker volume create failed: " + done.stderr.decode()[-300:])

    def run(self, command: Sequence[str], timeout: int) -> tuple[int | None, str]:
        """Run one container to its end. ``None`` as exit code means it ran out of time
        and was killed."""
        name = command[command.index("--name") + 1]
        try:
            done = self._run(command, timeout)
        except subprocess.TimeoutExpired as error:
            self.stop(name)
            text = (error.stdout or b"") + (error.stderr or b"")
            return None, text.decode("utf-8", "replace")
        except BaseException:
            # interrupted: the container must not outlive this script
            self.stop(name)
            raise
        return done.returncode, (done.stdout + done.stderr).decode("utf-8", "replace")

    def stop(self, name: str) -> None:
        for command in (["docker", "kill", name], ["docker", "rm", "--force", name]):
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                self._run(command, 60)


# -- Synthesis ---------------------------------------------------------------------------------


def write_outcome(cache: Cache, unit: Unit, outcome: Mapping[str, Any]) -> None:
    directory = cache.output(unit)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / OUTCOME_FILE
    if path.is_symlink():
        path.unlink()
    path.write_text(json.dumps(outcome, indent=2) + "\n", encoding="utf-8")


def cached_outcome(cache: Cache, unit: Unit) -> dict[str, Any] | None:
    """The outcome this script recorded for a unit in the cache, if any."""
    path = cache.output(unit) / OUTCOME_FILE
    if path.is_symlink() or not path.is_file():
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(loaded, dict) or loaded.get("state") not in common.STATES:
        return None
    return loaded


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


def synthesize_unit(
    unit: Unit, repo: Repository, cache: Cache, docker: Docker, image: str, limits: Limits
) -> dict[str, Any]:
    """Bring one unit to its one state and record it in the cache."""
    if unit.method == common.METHOD_AS_IS:
        outcome = as_is_outcome(unit, repo, cache)
        write_outcome(cache, unit, outcome)
        return outcome

    directory = cache.output(unit)
    if directory.exists():
        shutil.rmtree(directory)
    output = directory / CONTAINER_OUTPUT
    output.mkdir(parents=True)
    if sys.platform.startswith("linux"):
        # on Linux the sample account of the container must be able to write here
        output.chmod(0o777)
    if not cache.worktree(repo).is_dir():
        outcome = final_outcome(
            None, output, "the repository is not in the cache: run corpus_fetch.py"
        )
        write_outcome(cache, unit, outcome)
        return outcome

    deps, synth = unit_commands(unit, repo, cache, image, limits)
    volume = volume_name(unit)
    log = []
    try:
        docker.volume(volume, create=True)
        written = None
        fallback = ""
        for phase, command, seconds in (
            ("dependency", deps, limits.deps_seconds),
            ("synthesis", synth, limits.synth_seconds),
        ):
            code, text = docker.run(command, seconds)
            log.append(f"== {phase} phase, exit {code}\n{text}")
            written = read_container_outcome(output)
            if code is None:
                written, fallback = None, f"timed out after {seconds} s in the {phase} phase"
                break
            if code != 0:
                written = None
                fallback = f"the container ended with exit code {code} in the {phase} phase: " + (
                    "out of memory or killed" if code == 137 else common.tail(text.strip(), 300)
                )
                break
            if written is not None:
                break
        else:
            fallback = "the container left no outcome"
        outcome = final_outcome(written, output, fallback or "the container left no outcome")
    finally:
        docker.volume(volume, create=False)
    outcome.setdefault("tools", {})["image"] = image
    (directory / "docker.log").write_text("\n".join(log), encoding="utf-8")
    write_outcome(cache, unit, outcome)
    return outcome


@contextlib.contextmanager
def single_run(cache: Cache) -> Iterator[None]:
    """One synthesis at a time on a cache: one container at a time on the machine."""
    cache.root.mkdir(parents=True, exist_ok=True)
    path = cache.root / "synthesize.lock"
    with path.open("w", encoding="utf-8") as handle:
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


def run_units(
    manifest: Manifest,
    cache: Cache,
    units: Sequence[Unit],
    *,
    limits: Limits,
    force: bool,
    retry_failed: bool,
    verbose: bool,
) -> dict[str, int]:
    docker = Docker(verbose=verbose)
    image = image_tag()
    needs_container = any(unit.method != common.METHOD_AS_IS for unit in units)
    if needs_container:
        docker.require()
        if not docker.has_image(image):
            raise CorpusError(f"the image {image} is not built: run `corpus_synthesize.py build`")
    counts: dict[str, int] = {}
    with single_run(cache):
        for index, unit in enumerate(units, 1):
            before = cached_outcome(cache, unit)
            redo = force or (
                retry_failed and before is not None and before["state"] == common.STATE_FAILED
            )
            started = time.monotonic()
            if before is not None and not redo:
                outcome, how = before, "kept"
            else:
                outcome = synthesize_unit(
                    unit, manifest.repository(unit.repository), cache, docker, image, limits
                )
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
            entry["outcome"] = {
                key: one_line(outcome[key]) if key in ("reason", "error") else outcome[key]
                for key in ("state", "date", "inputs", "reason", "error", "notes", "tools")
                if key in outcome
            }
    checked = common.parse_manifest(data, manifest.path)
    manifest.path.write_text(common.render_manifest(checked.data), encoding="utf-8")
    return have, missing


def status(manifest: Manifest, cache: Cache) -> str:
    table: dict[str, dict[str, int]] = {}
    for unit in manifest.units():
        outcome = cached_outcome(cache, unit)
        state = outcome["state"] if outcome else "no outcome"
        table.setdefault(unit.kind, {}).setdefault(state, 0)
        table[unit.kind][state] += 1
    states = [*common.STATES, "no outcome"]
    lines = [f"{'kind':26}" + "".join(f"{state:>13}" for state in states)]
    for kind in sorted(table):
        lines.append(f"{kind:26}" + "".join(f"{table[kind].get(state, 0):>13}" for state in states))
    return "\n".join(lines)


def selftest(cache: Cache, docker: Docker, image: str, limits: Limits) -> bool:
    """Run the driver's self-test in both configurations and print what it found."""
    base = cache.root / "selftest"
    shutil.rmtree(base, ignore_errors=True)
    sample, output = base / "sample", base / "out"
    sample.mkdir(parents=True)
    output.mkdir()
    if sys.platform.startswith("linux"):
        output.chmod(0o777)
    shared = {"image": image, "sample": sample, "output": output, "limits": limits}
    volume = "tc-corpus-selftest"
    passed = True
    try:
        docker.volume(volume, create=True)
        for phase, command in (
            (
                "dependency phase (network closed down to DNS and public TCP 443)",
                deps_command(
                    name="tc-corpus-selftest-deps",
                    volume=volume,
                    driver=["selftest", "--expect-network"],
                    **shared,  # type: ignore[arg-type]
                ),
            ),
            (
                "synthesis phase (no network)",
                synth_command(
                    name="tc-corpus-selftest-synth",
                    volume=volume,
                    driver=["selftest"],
                    **shared,  # type: ignore[arg-type]
                ),
            ),
        ):
            code, text = docker.run(command, 180)
            print(f"== {phase}: exit {code}")
            try:
                result = json.loads(text[text.index("{") :])
            except ValueError:
                print(common.tail(text, 1000))
                passed = False
                continue
            for name, good in result["checks"].items():
                print(f"   {'ok  ' if good else 'FAIL'}  {name}")
            passed = passed and bool(result["passed"]) and code == 0
    finally:
        docker.volume(volume, create=False)
        shutil.rmtree(base, ignore_errors=True)
    return passed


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
        docker = Docker(verbose=arguments.verbose)
        image = image_tag()
        if arguments.command == "build":
            docker.require()
            docker.build(image)
            print(f"built {image}")
        elif arguments.command == "selftest":
            docker.require()
            if not docker.has_image(image):
                raise CorpusError(f"the image {image} is not built: run `build` first")
            return 0 if selftest(cache, docker, image, Limits()) else 1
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
                for command in unit_commands(unit, repo, cache, image, Limits()):
                    print(" ".join(command))
    except CorpusError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted: the container was stopped; run again to continue", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())

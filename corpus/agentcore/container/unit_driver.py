#!/usr/bin/env python3
"""Turn one sample into scanner input. This file runs inside the container only.

``corpus_synthesize.py`` starts the container twice for a unit, with one work volume
shared between the two runs:

- ``deps`` runs with a network that reaches package registries and nothing private.
  It copies the read-only sample into the work volume and installs what the sample
  depends on (``npm ci``, ``pip install``, ``terraform init``).
- ``synth`` runs with no network at all. It is the phase that executes the sample:
  ``cdk synth`` with context lookups disabled, or ``terraform plan -refresh=false``
  with mock credentials. Nothing is ever applied or deployed.

Every run ends by writing ``/work/out/outcome.json`` with exactly one state:
``synthesized``, ``skipped`` with a reason, or ``failed`` with the error text.
``/work/out/log.txt`` holds the output of every command. The host copies ``/work/out``
out of the work volume and reads it as untrusted data; nothing here can write to the
host.

``selftest`` checks, from the inside, that the container is as closed as it should be.

Standard library only. The sample is data to this file: it is copied, and handed to
npm, pip, the CDK CLI and Terraform, and is never imported.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qs

SAMPLE: Final = Path("/sample")
WORK: Final = Path("/work")
# What the host copies out of the work volume after each phase.
OUT: Final = WORK / "out"
SOURCE: Final = WORK / "src"
HOME: Final = WORK / "home"
VENV: Final = WORK / "venv"
STATE_FILE: Final = WORK / "state.json"
CDK_OUT: Final = WORK / "cdk.out"
TF_DIR: Final = WORK / "tf"

SYNTHESIZED: Final = "synthesized"
SKIPPED: Final = "skipped"
FAILED: Final = "failed"

OVERRIDE_FILE: Final = "zz_threatcode_corpus_override.tf"
PLACEHOLDER_FILE: Final = "zz_threatcode_corpus_placeholders.auto.tfvars.json"
EXAMPLE_VARS_FILE: Final = "zz_threatcode_corpus_example.auto.tfvars"
NEEDS_LIVE_ACCOUNT: Final = "needs live account"

# Not credentials: fixed strings that let the AWS providers start without an account.
MOCK_ACCESS_KEY: Final = "mock_access_key"
MOCK_SECRET_KEY: Final = "mock_secret_key"  # noqa: S105 - a fixed stand-in, as said above
MOCK_REGION: Final = "us-east-1"
# The account id AWS reserves for documentation, for a file that must name an account.
PLACEHOLDER_ACCOUNT: Final = "123456789012"
PLACEHOLDER_TARGETS: Final = [
    {"name": "default", "account": PLACEHOLDER_ACCOUNT, "region": MOCK_REGION}
]

LOG_LIMIT: Final = 2_000_000
ERROR_LIMIT: Final = 600

# What tools draw around their messages: box lines and a cross. Built from code points.
_FRAME: Final = " \t" + "".join(chr(code) for code in (0x2502, 0x2577, 0x2575, 0x2718))
# A line that states an error: the word itself, an exception name, or a usual phrasing.
_SAYS_ERROR: Final = re.compile(
    r"\b\w*(Error|ERROR|Exception)\b|\berror\b|ERR!|\b[Ff]ailed\b|\b[Cc]annot\b"
    r"|not found|No such|\bdenied\b|\b[Mm]issing\b"
)
_ANSI: Final = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# A line of a Terraform plan: a change marker, or a comment that names a resource.
_PLAN_LINE: Final = re.compile(r"^(?:[-+~]|-/\+|\+/-|<=)\s|^#\s")


class Finished(Exception):  # noqa: N818 - control flow: the unit has reached its one state
    """The unit has its outcome; nothing more is to be done in this run."""

    def __init__(self, state: str, text: str, notes: Sequence[str] = ()) -> None:
        super().__init__(text)
        self.state = state
        self.text = text
        self.notes = list(notes)


# -- Logging and running ---------------------------------------------------------------


def log(text: str) -> None:
    try:
        if OUT.joinpath("log.txt").exists() and OUT.joinpath("log.txt").stat().st_size > LOG_LIMIT:
            return
        with OUT.joinpath("log.txt").open("a", encoding="utf-8") as handle:
            handle.write(text if text.endswith("\n") else text + "\n")
    except OSError:
        pass


def base_environment() -> dict[str, str]:
    """The environment every command of a sample gets. It names no credential file and
    no profile, and nothing of the environment the container was started with except
    the search path."""
    return {
        "PATH": f"{VENV}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": str(HOME),
        "TMPDIR": "/tmp",  # noqa: S108 - the container's own tmpfs, of this one unit
        "LANG": "C.UTF-8",
        "CI": "true",
        "NO_COLOR": "1",
        "npm_config_cache": str(HOME / ".npm"),
        "npm_config_update_notifier": "false",
        "npm_config_fund": "false",
        "npm_config_audit": "false",
        "PNPM_HOME": str(HOME / ".pnpm"),
        "npm_config_store_dir": str(HOME / ".pnpm-store"),
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_INPUT": "1",
        "PIP_CACHE_DIR": str(HOME / ".cache" / "pip"),
        "UV_CACHE_DIR": str(HOME / ".cache" / "uv"),
        "VIRTUAL_ENV": str(VENV),
        # AWS: a fixed region, no metadata service, and files that do not exist
        "AWS_REGION": MOCK_REGION,
        "AWS_DEFAULT_REGION": MOCK_REGION,
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_SHARED_CREDENTIALS_FILE": str(HOME / "no-such-credentials"),
        "AWS_CONFIG_FILE": str(HOME / "no-such-config"),
        "AWS_MAX_ATTEMPTS": "1",
        "CDK_DISABLE_CLI_TELEMETRY": "true",
        "CDK_DEFAULT_REGION": MOCK_REGION,
        "JSII_SILENCE_WARNING_UNTESTED_NODE_VERSION": "1",
        "TF_IN_AUTOMATION": "1",
        "TF_INPUT": "0",
        "CHECKPOINT_DISABLE": "1",
    }


def run(
    command: Sequence[str], cwd: Path, extra: Mapping[str, str] | None = None
) -> tuple[int, str]:
    """Run ``command`` and return its exit code and its output, which is also logged."""
    environment = base_environment()
    environment.update(extra or {})
    log(f"\n$ (in {cwd}) {' '.join(command)}")
    started = time.monotonic()
    try:
        finished = subprocess.run(  # noqa: S603 - an argument list of this driver, no shell
            list(command),
            cwd=cwd,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
    except OSError as error:
        log(f"could not start: {error}")
        return 127, f"could not start {command[0]}: {error}"
    output = _ANSI.sub("", finished.stdout.decode("utf-8", "replace"))
    log(output[-200_000:])
    log(f"[exit {finished.returncode} after {time.monotonic() - started:.0f}s]")
    return finished.returncode, output


def shorten(text: str, limit: int = ERROR_LIMIT) -> str:
    """One line of at most ``limit`` characters."""
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 6] + " [...]"


def error_lines(output: str, limit: int = ERROR_LIMIT) -> str:
    """What in ``output`` says why a command failed, without source code.

    Lines that state an error are kept, the lines of code that tools print around
    them are not: an outcome records why a sample failed and does not quote it.
    """
    kept, generic = [], []
    for line in output.splitlines():
        stripped = line.strip(_FRAME)
        # a source excerpt, as Terraform and esbuild print it: "  12:   name = var.name"
        if not stripped or re.match(r"^\d+\s*[:|]", stripped) or stripped.startswith("You can "):
            continue
        # a line of a plan, which shows the sample's values: "+ name = ..."
        if _PLAN_LINE.match(stripped):
            continue
        if re.search(r"Subprocess exited with error|A complete log of this run", stripped):
            generic.append(stripped)
        elif _SAYS_ERROR.search(stripped):
            kept.append(stripped)
    kept = kept or generic
    if not kept:
        kept = [line.strip() for line in output.splitlines() if line.strip()][-3:]
    return shorten(" | ".join(dict.fromkeys(kept)), limit)


def write_outcome(
    state: str, text: str = "", inputs: Sequence[str] = (), notes: Sequence[str] = ()
) -> None:
    outcome: dict[str, Any] = {"state": state, "inputs": list(inputs), "notes": list(notes)}
    if state == SKIPPED:
        outcome["reason"] = text
    elif state == FAILED:
        outcome["error"] = text or "failed without an error message"
    outcome["tools"] = tool_versions()
    OUT.joinpath("outcome.json").write_text(json.dumps(outcome, indent=2) + "\n", "utf-8")
    log(f"\noutcome: {state} {text}")


def tool_versions() -> dict[str, str]:
    versions = {}
    for name, command in (
        ("terraform", ["terraform", "version"]),
        ("aws-cdk", ["cdk", "--version"]),
        ("node", ["node", "--version"]),
        ("python", ["python3", "--version"]),
    ):
        try:
            done = subprocess.run(  # noqa: S603 - a fixed version query, no shell
                command, capture_output=True, env=base_environment(), check=False, timeout=60
            )
            versions[name] = done.stdout.decode("utf-8", "replace").splitlines()[0].strip()
        except (OSError, IndexError, subprocess.TimeoutExpired):
            versions[name] = "unknown"
    return versions


def load_state() -> dict[str, Any]:
    try:
        loaded = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Finished(FAILED, f"the dependency phase left no state: {error}") from error
    if not isinstance(loaded, dict):
        raise Finished(FAILED, "the dependency phase left no state")
    return loaded


def save_state(state: Mapping[str, Any]) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def copy_sample() -> None:
    """Copy the read-only sample into the work volume, where tools may write."""
    if SOURCE.exists():
        shutil.rmtree(SOURCE)
    HOME.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        SAMPLE,
        SOURCE,
        symlinks=True,
        ignore=shutil.ignore_patterns(".git", "node_modules", ".terraform", "cdk.out", ".venv"),
    )


def unit_directory(unit: str) -> Path:
    directory = (SOURCE / unit).resolve()
    if directory != SOURCE.resolve() and SOURCE.resolve() not in directory.parents:
        raise Finished(FAILED, f"the unit path {unit!r} leaves the sample")
    if not directory.is_dir():
        raise Finished(FAILED, f"the sample has no directory {unit!r}")
    return directory


def nearest(directory: Path, names: Sequence[str]) -> Path | None:
    """The closest directory, from ``directory`` up to the sample root, that holds one
    of ``names``."""
    root = SOURCE.resolve()
    current = directory
    while True:
        if any((current / name).is_file() for name in names):
            return current
        if current == root or root not in current.parents:
            return None
        current = current.parent


# -- CDK -------------------------------------------------------------------------------

_LOOKUP: Final = re.compile(
    r"Context lookups have been disabled|Cannot retrieve value from context provider"
    r"|context provider .* since account/region are not specified"
    r"|[Mm]issing context keys"
)
# The ways `cdk synth` is tried, in order, until one writes the app's templates: with
# or without an account in the environment, with asset bundling on or off.
#
# Without an account first: that is what the CDK CLI gives an app when it finds no
# credentials, and stacks stay environment-agnostic. Some apps refuse to start without
# an account; those get the documentation account, which in turn makes some of them ask
# for context lookups, and those are skipped. With bundling on first: turning it off is
# for apps that want Docker, or the dependencies of the code they package, to build an
# asset; an asset is not what is scanned.
CDK_ATTEMPTS: Final = ((False, True), (False, False), (True, True), (True, False))
# Where the stand-in for `docker` is: see container/docker-stub.sh.
NO_DOCKER: Final = "/opt/threatcode-corpus/no-docker"
# A stack name that no sample has. Selecting it "exclusively" makes the CDK CLI
# synthesize the whole app while bundling the assets of no stack.
_NO_STACK: Final = "ThreatCodeCorpusSelectsNoStack"


def cdk_app_command(directory: Path) -> str:
    try:
        settings = json.loads((directory / "cdk.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Finished(FAILED, f"cdk.json cannot be read: {error}") from error
    app = settings.get("app") if isinstance(settings, dict) else None
    if not isinstance(app, str) or not app.strip():
        raise Finished(FAILED, "cdk.json names no app command")
    return app


def cdk_language(app: str, directory: Path) -> str:
    words = app.replace("&&", " ").split()
    first = words[0] if words else ""
    if first in ("mvn", "gradle", "java") or "mvn " in app or "gradlew" in app:
        return "java"
    if first == "dotnet" or "dotnet run" in app:
        return "csharp"
    if first == "go" or "go run" in app or "go mod" in app:
        return "go"
    if re.search(r"\bpython[0-9.]*\b|\buv run\b|\.py\b|\bpoetry run\b", app):
        return "python"
    if re.search(r"\b(npx|node|ts-node|tsx|bun|deno)\b|\.[cm]?[jt]s\b", app):
        return "node"
    if (directory / "package.json").is_file():
        return "node"
    if (directory / "requirements.txt").is_file() or (directory / "app.py").is_file():
        return "python"
    return "unknown"


def install_node(directory: Path, notes: list[str]) -> str | None:
    """Install Node.js dependencies without running any package script.

    Returns the directory the package manager ran in, or ``None`` when the sample has
    no package.json.
    """
    where = nearest(directory, ["package.json"])
    if where is None:
        return None
    workspace = nearest(directory, ["pnpm-workspace.yaml", "pnpm-lock.yaml"])
    if workspace is not None:
        # a pnpm workspace: npm cannot resolve its `workspace:` dependencies
        # no lifecycle script of the project or a dependency, and no pnpmfile hook
        flags = ["--ignore-scripts", "--ignore-pnpmfile", "--reporter=append-only"]
        code, output = run(["pnpm", "install", "--frozen-lockfile", *flags], workspace)
        if code != 0:
            notes.append("pnpm install --frozen-lockfile failed, so the lock file was not honoured")
            code, output = run(["pnpm", "install", "--no-frozen-lockfile", *flags], workspace)
        if code != 0:
            raise Finished(FAILED, "pnpm install failed: " + error_lines(output), notes)
        notes.append(
            f"dependencies were installed with pnpm in {workspace.relative_to(SOURCE) or '.'}"
        )
        return str(where)
    locked = (where / "package-lock.json").is_file()
    flags = ["--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"]
    code, output = run(["npm", "ci" if locked else "install", *flags], where)
    if code != 0 and locked:
        notes.append("npm ci failed, so npm install was used and the lock file was not honoured")
        code, output = run(["npm", "install", *flags], where)
    if code != 0 and "ERESOLVE" in output:
        notes.append("npm install could not resolve peer dependencies: --legacy-peer-deps was used")
        code, output = run(["npm", "install", "--legacy-peer-deps", *flags], where)
    if code != 0:
        raise Finished(FAILED, "npm install failed: " + error_lines(output), notes)
    if where != directory:
        notes.append(
            f"Node.js dependencies were installed in {where.relative_to(SOURCE) or '.'}, "
            "the nearest directory with a package.json"
        )
    return str(where)


_NPX_TOOL: Final = re.compile(r"\bnpx\s+(?:(?:--yes|-y|--no-install|--no)\s+)*([@A-Za-z0-9._/-]+)")


def install_npx_tools(app: str, directory: Path, npm_dir: str, notes: list[str]) -> None:
    """Install what the app command starts through ``npx`` and the sample does not list.

    ``npx ts-node`` downloads ts-node when it is missing. The phase that runs the app has
    no network, so the download happens here instead.
    """
    for tool in dict.fromkeys(_NPX_TOOL.findall(app)):
        name = tool.rsplit("/", 1)[-1]
        places = (Path(npm_dir), directory)
        if tool == "cdk" or any(
            (place / "node_modules" / ".bin" / name).exists() for place in places
        ):
            continue
        packages = [tool, "typescript"] if name == "ts-node" else [tool]
        flags = ["--no-save", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"]
        code, _output = run(["npm", "install", *flags, *packages], Path(npm_dir))
        if code == 0:
            notes.append(
                f"installed {' and '.join(packages)}: the app is started with `npx {name}` "
                "and the sample does not list it as a dependency"
            )


def install_packaged_code(directory: Path, notes: list[str]) -> None:
    """Get what an AgentCore CLI project needs to package its agent code when it is
    synthesized: the Node.js dependencies of TypeScript agents, and the wheels of
    Python agents.

    Such a project keeps its CDK app in ``agentcore/cdk`` and its agents in ``app/*``,
    and its constructs package the agent code during ``cdk synth``, which fails when
    the agent's own dependencies are absent. No package script runs here either.
    """
    if directory.name != "cdk" or not (directory.parent / "agentcore.json").is_file():
        return
    targets = directory.parent / "aws-targets.json"
    if not targets.exists():
        # The AgentCore CLI writes this file from the caller's account when it deploys,
        # and projects do not commit it. Without it the app refuses to synthesize.
        targets.write_text(json.dumps(PLACEHOLDER_TARGETS, indent=2) + "\n", encoding="utf-8")
        notes.append(
            "a placeholder agentcore/aws-targets.json was supplied "
            f"(account {PLACEHOLDER_ACCOUNT}, {MOCK_REGION}): the project does not hold one"
        )
    project = directory.parent.parent
    installed = []
    for package in sorted(project.glob("app/*/package.json")):
        if package.is_symlink() or not package.is_file():
            continue
        code, _output = run(
            ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"],
            package.parent,
        )
        if code == 0:
            installed.append(package.parent.relative_to(SOURCE).as_posix())
    if installed:
        notes.append(
            "also installed the dependencies of the agent code the app packages: "
            + ", ".join(installed)
        )
    fetched = fetch_packaged_wheels(project, directory.parent / "agentcore.json")
    if fetched:
        notes.append(
            "the wheels of the Python agent code the app packages were downloaded ahead: "
            + ", ".join(fetched)
        )


# The platform the AgentCore constructs ask wheels for first when they package Python code.
AGENT_WHEEL_PLATFORM: Final = "aarch64-manylinux2014"
_AGENT_PYTHON: Final = re.compile(r"PYTHON_(\d+)_(\d+)")


def fetch_packaged_wheels(project: Path, configuration: Path) -> list[str]:
    """Download, into uv's cache, the wheels that an AgentCore CLI project installs
    when it packages its Python agents during ``cdk synth``.

    The constructs run ``uv pip install --target ... --only-binary :all:`` for every
    Python agent while the app is synthesized, which needs the network that the
    synthesis phase does not have. The same command runs here, into a directory that
    is thrown away, so that the synthesis phase finds every wheel in the cache.
    Only wheels are downloaded: nothing is built and no code of the sample runs.
    """
    try:
        text = configuration.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    versions = sorted({f"{major}.{minor}" for major, minor in _AGENT_PYTHON.findall(text)})
    fetched = []
    for index, pyproject in enumerate(sorted(project.glob("app/*/pyproject.toml"))):
        if pyproject.is_symlink() or not pyproject.is_file():
            continue
        requirements = pyproject
        if (pyproject.parent / "uv.lock").is_file():
            # the constructs install what the lock file pins: export the same list
            requirements = WORK / f"agent-requirements-{index}.txt"
            code, _output = run(
                [
                    "uv", "export", "--no-default-groups", "--no-emit-project", "--quiet",
                    "--no-emit-local", "--output-file", str(requirements),
                ],
                pyproject.parent,
            )  # fmt: skip
            if code != 0:
                continue
        for version in versions or ["3.12"]:
            target = WORK / "agent-wheels" / f"{index}-{version}"
            code, _output = run(
                [
                    "uv", "pip", "install", "--target", str(target), "--python-version", version,
                    "--python-platform", AGENT_WHEEL_PLATFORM, "-r", str(requirements),
                    "--only-binary", ":all:",
                ],
                project,
            )  # fmt: skip
            shutil.rmtree(target, ignore_errors=True)
            if code == 0:
                fetched.append(f"{pyproject.parent.relative_to(SOURCE).as_posix()} ({version})")
    return fetched


CDK_LIBRARY: Final = "aws-cdk-lib"


def pyproject_dependencies(path: Path) -> list[str]:
    """The dependencies a pyproject.toml declares, read as data: those of the project,
    and those of every dependency group or extra that lists the CDK library."""
    try:
        # Python 3.11 and later, which is what the image has
        tomllib = importlib.import_module("tomllib")
    except ImportError:  # pragma: no cover - only on an older interpreter
        return []
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    project = document.get("project", {})
    if not isinstance(project, dict):
        return []
    found = [item for item in project.get("dependencies", []) if isinstance(item, str)]
    groups = [document.get("dependency-groups", {}), project.get("optional-dependencies", {})]
    for group in groups:
        for members in group.values() if isinstance(group, dict) else []:
            listed = [item for item in members if isinstance(item, str)]
            if any(CDK_LIBRARY in item.replace("_", "-") for item in listed):
                found += listed
    return list(dict.fromkeys(found))


def requirement_files(where: Path) -> list[Path]:
    """The requirements files of one directory, the one that lists the CDK library first."""
    files = [
        path
        for path in sorted(where.glob("requirements*.txt"))
        if path.is_file() and not path.is_symlink()
    ]
    return sorted(
        files, key=lambda path: (not lists_the_cdk(path), path.name != "requirements.txt")
    )


def lists_the_cdk(path: Path) -> bool:
    try:
        return CDK_LIBRARY in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def python_requirements(directory: Path) -> tuple[Path, list[str], str] | None:
    """Where the Python dependencies of a CDK app are listed: the directory to run pip
    in, the arguments that name them, and what to note. ``None`` when nothing lists any.

    The file that lists the CDK library wins: at or above the app, then anywhere in the
    sample. Failing that, the nearest file at or above the app is taken.
    """
    root = SOURCE.resolve()
    above = [
        directory,
        *[parent for parent in directory.parents if root in (parent, *parent.parents)],
    ]
    fallback: tuple[Path, list[str], str] | None = None
    for where in above:
        declared = pyproject_dependencies(where / "pyproject.toml")
        cdk_declared = [item for item in declared if "aws-cdk" in item.replace("_", "-")]
        for path in requirement_files(where):
            source = path.relative_to(root).as_posix()
            if lists_the_cdk(path):
                if cdk_declared:
                    # the pyproject.toml beside it names CDK modules too, often more of them
                    return where, ["-r", path.name, *cdk_declared], f"{source} and pyproject.toml"
                return where, ["-r", path.name], source
            fallback = fallback or (where, ["-r", path.name], source)
        if declared:
            source = (where / "pyproject.toml").relative_to(root).as_posix()
            choice = (where, declared, f"the dependencies that {source} declares")
            if any(CDK_LIBRARY in item.replace("_", "-") for item in declared):
                return choice
            fallback = fallback or choice
    elsewhere = []
    for path in root.rglob("requirements*.txt"):
        relative = path.relative_to(root).parts
        if len(relative) > 7 or {"node_modules", ".venv", "site-packages"} & set(relative):
            continue
        if path.is_file() and not path.is_symlink() and lists_the_cdk(path):
            shared = len(os.path.commonpath([directory, path.parent]))
            elsewhere.append((-shared, len(relative), path.as_posix(), path))
    if elsewhere:
        path = min(elsewhere)[3]
        return path.parent, ["-r", path.name], path.relative_to(root).as_posix()
    return fallback


def install_python(directory: Path, app: str, notes: list[str]) -> None:
    """Create a virtual environment and install what the app says it needs."""
    code, output = run(["python3", "-m", "venv", str(VENV)], WORK)
    if code != 0:
        raise Finished(FAILED, "python3 -m venv failed: " + error_lines(output), notes)
    if ".venv/" in app and not (directory / ".venv").exists():
        # the app command starts the interpreter of a virtual environment beside it
        os.symlink(VENV, directory / ".venv")
    pip = [str(VENV / "bin" / "python"), "-m", "pip", "install", "--prefer-binary", "--quiet"]
    chosen = python_requirements(directory)
    if chosen is None:
        where, arguments = directory, [CDK_LIBRARY, "constructs"]
        notes.append("no requirements file was found: installed aws-cdk-lib and constructs")
    else:
        where, arguments, source = chosen
        if arguments != ["-r", "requirements.txt"] or where != directory:
            notes.append(f"Python dependencies were installed from {source}")
    code, output = run([*pip, *arguments], where)
    if code != 0:
        raise Finished(FAILED, "pip install failed: " + error_lines(output), notes)
    if not list(VENV.glob("lib/python*/site-packages/aws_cdk")):
        # what was found lists what the agent needs, not what the CDK app needs
        code, output = run([*pip, CDK_LIBRARY, "constructs"], where)
        if code != 0:
            raise Finished(FAILED, "pip install failed: " + error_lines(output), notes)
        notes.append("aws-cdk-lib was not among the listed dependencies and was installed too")


def deps_cdk(unit: str) -> None:
    directory = unit_directory(unit)
    app = cdk_app_command(directory)
    language = cdk_language(app, directory)
    notes: list[str] = []
    if language in ("java", "csharp", "go", "unknown"):
        raise Finished(
            SKIPPED,
            f"the CDK app is started with {shorten(app, 80)!r}: "
            f"{language} apps are not supported by the container image",
        )
    npm_dir = install_node(directory, notes)
    if npm_dir is not None:
        install_npx_tools(app, directory, npm_dir, notes)
    install_packaged_code(directory, notes)
    if language == "python":
        install_python(directory, app, notes)
    elif npm_dir is None:
        raise Finished(FAILED, "the CDK app has no package.json to install from", notes)
    save_state({"kind": "cdk", "app": app, "language": language, "npm": npm_dir, "notes": notes})


def cdk_command(extra: Sequence[str] = ()) -> list[str]:
    """The one CDK command a sample is run with: synth, with context lookups disabled."""
    return [
        "cdk",
        "synth",
        "--no-lookups",
        "--quiet",
        "--no-notices",
        "--no-version-reporting",
        "--no-color",
        "--output",
        str(CDK_OUT),
        *extra,
    ]


def collect_templates() -> list[str]:
    """Copy every synthesized template to the output directory; return their paths."""
    found: list[str] = []
    if not CDK_OUT.is_dir():
        return found
    for path in sorted(CDK_OUT.rglob("*.template.json")):
        if path.is_symlink() or not path.is_file() or "asset." in path.parent.name:
            continue
        relative = Path("cdk.out") / path.relative_to(CDK_OUT)
        target = OUT / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        found.append(relative.as_posix())
    return found


def build_first(
    state: Mapping[str, Any], directory: Path, environment: Mapping[str, str], notes: list[str]
) -> None:
    """Run the sample's own build when its app is started from JavaScript that the
    repository does not hold, for example ``node dist/bin/app.js``.

    The build is the sample's code, so it runs here, in the phase without a network.
    """
    try:
        words = shlex.split(str(state.get("app", "")))
    except ValueError:
        return
    compiled = [word for word in words if word.endswith((".js", ".mjs", ".cjs"))]
    if not compiled or (directory / compiled[0]).exists():
        return
    where = Path(state["npm"]) if state.get("npm") else directory
    try:
        scripts = json.loads((where / "package.json").read_text(encoding="utf-8"))["scripts"]
    except (OSError, ValueError, KeyError, TypeError):
        return
    if not isinstance(scripts, dict) or "build" not in scripts:
        return
    code, output = run(["npm", "run", "build", "--loglevel=error"], where, environment)
    if code != 0:
        raise Finished(FAILED, "npm run build failed: " + error_lines(output), notes)
    notes.append(f"ran the sample's `npm run build` first: the app is started from {compiled[0]}")


def synth_cdk(unit: str) -> None:
    state = load_state()
    directory = unit_directory(unit)
    notes = list(state.get("notes", []))
    # The sample's own node_modules/.bin goes last on the search path: an app started
    # with a bare `ts-node` finds it, and `cdk` stays the CLI of the image, which is
    # never older than the library a sample pins.
    local_tools = ""
    if state.get("npm"):
        local_tools = f":{directory}/node_modules/.bin:{state['npm']}/node_modules/.bin"
    environment = {
        "PATH": base_environment()["PATH"] + local_tools,
        "UV_OFFLINE": "1",
        "UV_NO_SYNC": "1",
        "UV_PROJECT_ENVIRONMENT": str(VENV),
        "npm_config_offline": "true",
    }
    build_first(state, directory, environment, notes)

    errors: dict[str, str] = {}
    lookups = ""
    for with_account, bundling in CDK_ATTEMPTS:
        if lookups and not with_account:
            continue  # turning bundling off does not supply a context lookup
        attempt = dict(environment)
        if with_account:
            attempt["CDK_DEFAULT_ACCOUNT"] = PLACEHOLDER_ACCOUNT
        shutil.rmtree(CDK_OUT, ignore_errors=True)
        if bundling:
            code, output = run(cdk_command(), directory, attempt)
            done = code == 0
        else:
            attempt["PATH"] = f"{NO_DOCKER}:{attempt['PATH']}"
            _, output = run(cdk_command(["--exclusively", _NO_STACK]), directory, attempt)
            done = (CDK_OUT / "manifest.json").is_file() and _NO_STACK in output
        if done:
            if with_account:
                first = next(iter(errors.values()), "")
                notes.append(
                    f"CDK_DEFAULT_ACCOUNT was set to the documentation account "
                    f"{PLACEHOLDER_ACCOUNT}: without an account the app did not synthesize"
                    + (f" ({shorten(first, 160)})" if first else "")
                )
            if not bundling:
                notes.append("asset bundling was off: with it on, cdk synth failed")
            if not collect_templates():
                raise Finished(FAILED, "cdk synth wrote no template", notes)
            raise Finished(SYNTHESIZED, "", notes)
        if _LOOKUP.search(output):
            lookups = error_lines(output, 300)
        else:
            said = error_lines(output, 170)
            if said not in errors.values():
                errors[attempt_name(with_account, bundling)] = said
    if lookups:
        raise Finished(SKIPPED, "needs context lookups: " + lookups, notes)
    # what the plain attempt said first, then what changed when something was supplied
    told = [text if not name else f"{name}: {text}" for name, text in errors.items()]
    raise Finished(FAILED, "cdk synth failed: " + " || ".join(told), notes)


def attempt_name(with_account: bool, bundling: bool) -> str:
    """How an attempt differs from plain ``cdk synth``; empty for the plain one."""
    parts = []
    if with_account:
        parts.append("with the documentation account")
    if not bundling:
        parts.append("with asset bundling off")
    return " and ".join(parts)


# -- Terraform -----------------------------------------------------------------------------

_PROVIDER_BLOCK: Final = re.compile(r'^[ \t]*provider[ \t]+"([A-Za-z0-9_-]+)"[ \t]*\{', re.M)
_VARIABLE_BLOCK: Final = re.compile(r'^[ \t]*variable[ \t]+"([^"]+)"[ \t]*\{', re.M)
_ASSIGNED: Final = re.compile(r"^[ \t]*([A-Za-z_][A-Za-z0-9_-]*)[ \t]*=", re.M)
_EXAMPLE_VARS: Final = (
    "terraform.tfvars.example",
    "terraform.tfvars.sample",
    "terraform.tfvars.template",
    "example.tfvars",
    "terraform.example.tfvars",
)
# The four provider settings that keep the AWS provider from calling AWS to start.
SKIP_SETTINGS: Final = (
    "skip_credentials_validation",
    "skip_requesting_account_id",
    "skip_metadata_api_check",
    "skip_region_validation",
)
_CREDENTIAL_SETTINGS: Final = ("profile", "shared_credentials_files", "shared_config_files")
_DATA_ADDRESS: Final = re.compile(r"\bwith ((?:module\.[^\s,]+\.)*data\.[A-Za-z0-9_]+\.[^\s,]+)")
_PROVIDER_ADDRESS: Final = re.compile(
    r'\bwith provider\["registry\.terraform\.io/hashicorp/([a-z0-9-]+)"\]'
)
_PROVIDER_START: Final = re.compile(
    r"configuring Terraform AWS Provider|no valid credential sources"
    r"|failed to get shared config profile|validating provider credentials"
    r"|Retrieving AWS account details|retrieving caller identity from STS"
    r"|AWS account ID not allowed"
)


def block_body(text: str, start: int) -> str:
    """The text between the brace that opens at or after ``start`` and its partner."""
    opening = text.find("{", start)
    depth = 0
    index = opening
    in_string = False
    while 0 <= index < len(text):
        char = text[index]
        if in_string:
            if char == "\\":
                index += 1
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[opening + 1 : index]
        index += 1
    return text[opening + 1 :]


def top_level(body: str) -> str:
    """``body`` without the content of its nested blocks."""
    kept = []
    depth = 0
    for char in body:
        if char in "{[(":
            depth += 1
        elif char in "}])":
            depth -= 1
        elif depth == 0:
            kept.append(char)
    return "".join(kept)


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"^[ \t]*(#|//).*$", "", text, flags=re.M)


def read_root(directory: Path) -> str:
    parts = []
    for path in sorted(directory.glob("*.tf")):
        if path.name != OVERRIDE_FILE and path.is_file() and not path.is_symlink():
            parts.append(strip_comments(path.read_text(encoding="utf-8", errors="replace")))
    return "\n".join(parts)


def provider_configurations(text: str) -> list[tuple[str, str | None, list[str]]]:
    """Every provider block of a root module: its name, its alias, and which settings
    that point at credentials it sets."""
    found = []
    for match in _PROVIDER_BLOCK.finditer(text):
        body = top_level(block_body(text, match.end() - 1))
        alias = re.search(r'^[ \t]*alias[ \t]*=[ \t]*"([^"]+)"', body, re.M)
        names = set(_ASSIGNED.findall(body))
        found.append(
            (
                match.group(1),
                alias.group(1) if alias else None,
                [name for name in _CREDENTIAL_SETTINGS if name in names],
            )
        )
    return found


def override_text(text: str, *, awscc: bool = False) -> str:
    """The override file: a local backend, and for every AWS provider configuration the
    four skip settings and mock credentials.

    ``awscc`` adds a default configuration for the awscc provider, for a module tree
    that uses it without configuring it.
    """
    lines = [
        "# Written by the ThreatCode corpus runner inside the container.",
        "# It is not part of the sample: it keeps Terraform away from any real account.",
        "terraform {",
        '  backend "local" {',
        f'    path = "{TF_DIR}/terraform.tfstate"',
        "  }",
        "}",
    ]
    configurations = provider_configurations(text)
    if not any(name == "aws" and alias is None for name, alias, _ in configurations):
        configurations.append(("aws", None, []))
    if awscc and not any(name == "awscc" and alias is None for name, alias, _ in configurations):
        configurations.append(("awscc", None, []))
    for name, alias, credential_settings in configurations:
        if name not in ("aws", "awscc"):
            continue
        lines.append(f'provider "{name}" {{')
        if alias is not None:
            lines.append(f'  alias = "{alias}"')
        lines.append(f'  access_key = "{MOCK_ACCESS_KEY}"')
        lines.append(f'  secret_key = "{MOCK_SECRET_KEY}"')
        # without a network every call fails at once; do not let the provider retry it
        lines.append("  max_retries = 1")
        if name == "aws":
            lines += [f"  {setting} = true" for setting in SKIP_SETTINGS]
            # STS goes to the stand-in on the loopback of the synthesis phase, which
            # has no other network: every other endpoint stays unreachable
            lines += ["  endpoints {", f'    sts = "{STS_ENDPOINT}"', "  }"]
        lines += [f"  {setting} = null" for setting in credential_settings]
        lines.append("}")
    return "\n".join(lines) + "\n"


def placeholder(type_text: str) -> Any:
    """A value of the declared type that stands in for a variable the sample requires."""
    kind = type_text.strip()
    if kind.startswith("number"):
        return 1
    if kind.startswith("bool"):
        return False
    if kind.startswith(("list", "set", "tuple")):
        return []
    if kind.startswith(("map", "object")):
        return {}
    return "tc-placeholder"


def required_variables(text: str) -> dict[str, str]:
    """The variables of a root module that have no default, with their declared type."""
    found = {}
    for match in _VARIABLE_BLOCK.finditer(text):
        body = block_body(text, match.end() - 1)
        flat = top_level(body)
        if re.search(r"^[ \t]*default[ \t]*=", flat, re.M):
            continue
        declared = re.search(r"^[ \t]*type[ \t]*=[ \t]*([A-Za-z]+)", body, re.M)
        found[match.group(1)] = declared.group(1) if declared else "string"
    return found


def assigned_variables(directory: Path) -> set[str]:
    """The variables that files Terraform loads by itself already give a value."""
    names: set[str] = set()
    for path in sorted(directory.iterdir()):
        if not path.is_file() or path.is_symlink():
            continue
        if path.name == "terraform.tfvars" or path.name.endswith(".auto.tfvars"):
            text = strip_comments(path.read_text(encoding="utf-8", errors="replace"))
            names |= set(_ASSIGNED.findall(top_level(text)))
        elif path.name == "terraform.tfvars.json" or path.name.endswith(".auto.tfvars.json"):
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
            except ValueError:
                continue
            if isinstance(loaded, dict):
                names |= set(loaded)
    return names


def prepare_variables(directory: Path, text: str, notes: list[str]) -> None:
    required = required_variables(text)
    if not required:
        return
    if not required.keys() <= assigned_variables(directory):
        for name in _EXAMPLE_VARS:
            example = directory / name
            if example.is_file() and not example.is_symlink():
                shutil.copyfile(example, directory / EXAMPLE_VARS_FILE)
                notes.append(f"variable values were taken from the sample's own {name}")
                break
    missing = sorted(required.keys() - assigned_variables(directory))
    if missing:
        values = {name: placeholder(required[name]) for name in missing}
        (directory / PLACEHOLDER_FILE).write_text(json.dumps(values, indent=2), "utf-8")
        notes.append(
            "placeholder values were supplied for required variables: " + ", ".join(missing)
        )


def deps_terraform(unit: str) -> None:
    directory = unit_directory(unit)
    text = read_root(directory)
    if not text.strip():
        raise Finished(FAILED, "the root module has no .tf file")
    notes: list[str] = []
    TF_DIR.mkdir(parents=True, exist_ok=True)
    (directory / OVERRIDE_FILE).write_text(override_text(text), encoding="utf-8")
    shutil.copyfile(directory / OVERRIDE_FILE, OUT / OVERRIDE_FILE)
    prepare_variables(directory, text, notes)
    code, output = run(["terraform", "init", "-input=false", "-no-color"], directory)
    if code != 0:
        raise Finished(FAILED, "terraform init failed: " + error_lines(output), notes)
    installed = directory / ".terraform" / "providers" / "registry.terraform.io" / "hashicorp"
    if (installed / "awscc").is_dir():
        # a module uses the awscc provider: give it mock credentials and no retries too
        (directory / OVERRIDE_FILE).write_text(override_text(text, awscc=True), encoding="utf-8")
        shutil.copyfile(directory / OVERRIDE_FILE, OUT / OVERRIDE_FILE)
    save_state({"kind": "terraform", "notes": notes})


_ADDRESS: Final = re.compile(r"^with ([^\s,]+),?$")
_AWS_DATA: Final = re.compile(r"^(?:module\.[^\s]+?\.)*data\.aws(?:cc)?_[A-Za-z0-9_]+\.")
_AWS_CALL: Final = re.compile(
    r"operation error ([A-Za-z0-9 ]+?): ([A-Za-z0-9]+),.*"
    r"(?:request send failed|network is unreachable|no such host|dial tcp|InvalidAction)"
)


def plan_errors(output: str) -> list[tuple[str, str | None]]:
    """Every error a failed plan reports: its message and the address it is about."""
    found: list[tuple[str, str | None]] = []
    for line in output.splitlines():
        stripped = line.strip(_FRAME)
        if stripped.startswith("Error: "):
            found.append((stripped, None))
        elif found and found[-1][1] is None:
            address = _ADDRESS.match(stripped)
            if address:
                found[-1] = (found[-1][0], address.group(1))
    return found


def live_account_cause(message: str, address: str | None) -> str:
    """Why one plan error needs a live account, or an empty string when it does not."""
    provider = _PROVIDER_ADDRESS.search(f"with {address}") if address else None
    if address and _AWS_DATA.match(address):
        return f"data source {address}"
    if "AWS account ID not allowed" in message:
        return "provider aws checks allowed_account_ids against the account of a real caller"
    if _PROVIDER_START.search(message):
        if provider:
            return f"provider {provider.group(1)} validates credentials when it starts"
        return "a provider cannot start: " + shorten(message, 200)
    call = _AWS_CALL.search(message)
    if call:
        where = f"{address} " if address else ""
        return f"{where}calls {call.group(1)} {call.group(2)} while planning"
    return ""


def live_account_reason(output: str) -> str:
    """Why a failed plan needs a live account, or an empty string when it does not.

    A plan needs one when every error it reports is about something only a live
    account has: an AWS data source, an AWS API call made while planning, a provider
    that checks credentials or the account when it starts. An error of any other kind
    makes the plan a failure.
    """
    errors = plan_errors(output)
    causes = [live_account_cause(message, address) for message, address in errors]
    if not causes or not all(causes):
        return ""
    unique = list(dict.fromkeys(causes))
    data = [
        cause.removeprefix("data source ") for cause in unique if cause.startswith("data source ")
    ]
    others = [cause for cause in unique if not cause.startswith("data source ")]
    parts = []
    if data:
        more = f" and {len(data) - 5} more" if len(data) > 5 else ""
        parts.append("data sources " + ", ".join(sorted(data)[:5]) + more)
    parts += others
    return f"{NEEDS_LIVE_ACCOUNT}: " + "; ".join(parts)


# -- The STS stand-in ---------------------------------------------------------------------
#
# Most Terraform samples read ``data.aws_caller_identity``, which calls STS
# GetCallerIdentity. In the synthesis phase, which has no network, the AWS provider's
# STS endpoint is this stand-in on the container's own loopback. It answers
# GetCallerIdentity with the documentation account and refuses every other call. No
# real endpoint is contacted, and the mock keys are not checked because nothing could
# check them.

STS_HOST: Final = "127.0.0.1"
STS_PORT: Final = 47135
STS_ENDPOINT: Final = f"http://{STS_HOST}:{STS_PORT}"
STS_ARN: Final = f"arn:aws:iam::{PLACEHOLDER_ACCOUNT}:user/threatcode-corpus-stand-in"
STS_USER_ID: Final = "AIDAEXAMPLESTANDIN000"
GET_CALLER_IDENTITY: Final = "GetCallerIdentity"


def sts_action(headers: Mapping[str, str], body: bytes) -> str:
    """The STS action a request asks for, in the query or in the JSON protocol."""
    target = next((value for key, value in headers.items() if key.lower() == "x-amz-target"), "")
    if target:
        return target.rsplit(".", 1)[-1]
    try:
        form = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
    except ValueError:
        return ""
    return (form.get("Action") or [""])[0]


def sts_reply(headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
    """The stand-in's answer to one request: status, content type and body.

    GetCallerIdentity gets the documentation account; anything else is refused as
    STS refuses an action it does not know.
    """
    action = sts_action(headers, body)
    request_id = str(uuid.uuid4())
    json_protocol = any(key.lower() == "x-amz-target" for key in headers)
    if action == GET_CALLER_IDENTITY:
        if json_protocol:
            answer = {"Account": PLACEHOLDER_ACCOUNT, "Arn": STS_ARN, "UserId": STS_USER_ID}
            return 200, "application/x-amz-json-1.1", json.dumps(answer).encode()
        xml = (
            '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
            f"<GetCallerIdentityResult><Arn>{STS_ARN}</Arn><UserId>{STS_USER_ID}</UserId>"
            f"<Account>{PLACEHOLDER_ACCOUNT}</Account></GetCallerIdentityResult>"
            f"<ResponseMetadata><RequestId>{request_id}</RequestId></ResponseMetadata>"
            "</GetCallerIdentityResponse>"
        )
        return 200, "text/xml", xml.encode()
    message = "the ThreatCode corpus stand-in for STS answers GetCallerIdentity only"
    if json_protocol:
        answer = {"__type": "InvalidAction", "message": message}
        return 400, "application/x-amz-json-1.1", json.dumps(answer).encode()
    xml = (
        '<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
        f"<Error><Type>Sender</Type><Code>InvalidAction</Code><Message>{message}</Message>"
        f"</Error><RequestId>{request_id}</RequestId></ErrorResponse>"
    )
    return 400, "text/xml", xml.encode()


class StsStandIn:
    """The stand-in, served from a thread of this process while Terraform runs."""

    def __init__(self) -> None:
        self.actions: list[str] = []
        stand_in = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - the name http.server calls
                try:
                    length = max(0, min(int(self.headers.get("Content-Length") or 0), 65536))
                except ValueError:
                    length = 0
                body = self.rfile.read(length)
                headers = dict(self.headers.items())
                stand_in.actions.append(sts_action(headers, body)[:60] or "(none)")
                status, kind, answer = sts_reply(headers, body)
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002, ARG002 - the signature of BaseHTTPRequestHandler
                return

        self.server = ThreadingHTTPServer((STS_HOST, STS_PORT), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> StsStandIn:
        self.thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        if self.actions:
            log("STS stand-in requests: " + ", ".join(self.actions[:50]))

    def notes(self) -> list[str]:
        """What a unit's outcome says about the stand-in, when it was asked anything."""
        found = []
        answered = self.actions.count(GET_CALLER_IDENTITY)
        if answered:
            found.append(
                f"STS GetCallerIdentity was answered by a stand-in on the container's loopback "
                f"with the documentation account {PLACEHOLDER_ACCOUNT} ({answered} requests)"
            )
        refused = sorted(set(self.actions) - {GET_CALLER_IDENTITY})
        if refused:
            found.append("the STS stand-in refused: " + ", ".join(refused[:5]))
        return found


def terraform_plan_command() -> list[str]:
    """The one Terraform command that evaluates a sample: a plan that refreshes nothing."""
    return [
        "terraform",
        "plan",
        "-refresh=false",
        "-input=false",
        "-lock=false",
        "-no-color",
        f"-out={TF_DIR}/plan.bin",
    ]


def synth_terraform(unit: str) -> None:
    state = load_state()
    directory = unit_directory(unit)
    notes = list(state.get("notes", []))
    environment = {
        "AWS_ACCESS_KEY_ID": MOCK_ACCESS_KEY,
        "AWS_SECRET_ACCESS_KEY": MOCK_SECRET_KEY,
    }
    with StsStandIn() as stand_in:
        code, output = run(terraform_plan_command(), directory, environment)
    notes += stand_in.notes()
    if code != 0:
        reason = live_account_reason(output)
        if reason:
            raise Finished(SKIPPED, reason, notes)
        raise Finished(FAILED, "terraform plan failed: " + error_lines(output), notes)
    code, output = run(["terraform", "show", "-json", f"{TF_DIR}/plan.bin"], directory, environment)
    if code != 0:
        raise Finished(FAILED, "terraform show failed: " + error_lines(output), notes)
    try:
        plan = json.loads(output[output.index("{") :])
    except ValueError as error:
        raise Finished(FAILED, f"terraform show wrote no JSON: {error}", notes) from error
    if not isinstance(plan, dict) or "planned_values" not in plan:
        raise Finished(FAILED, "terraform show wrote JSON that is not a plan", notes)
    OUT.joinpath("plan.json").write_text(json.dumps(plan), encoding="utf-8")
    raise Finished(SYNTHESIZED, "", notes)


# -- Self-test ---------------------------------------------------------------------------


def can_connect(host: str, port: int, timeout: float = 4.0) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, "connected"
    except OSError as error:
        return False, type(error).__name__ + ": " + str(error)


def default_gateway() -> str | None:
    try:
        for line in Path("/proc/net/route").read_text(encoding="utf-8").splitlines()[1:]:
            fields = line.split()
            if len(fields) > 2 and fields[1] == "00000000":
                raw = bytes.fromhex(fields[2])
                return ".".join(str(part) for part in reversed(raw))
    except (OSError, ValueError):
        return None
    return None


def work_is_capped(limit: int) -> bool:
    """Whether the work volume is a tmpfs no larger than ``limit`` bytes."""
    try:
        mounts = Path("/proc/self/mounts").read_text(encoding="utf-8").splitlines()
        found = os.statvfs(WORK)
    except OSError:
        return False
    kinds = [
        line.split()[2] for line in mounts if len(line.split()) > 2 and line.split()[1] == str(WORK)
    ]
    return kinds[-1:] == ["tmpfs"] and 0 < found.f_blocks * found.f_frsize <= limit


def leave_files_for_the_host() -> None:
    """A regular file and a link in the output, to check that the host copies the
    first and not the second."""
    directory = OUT / "selftest"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "regular.txt").write_text("x", encoding="utf-8")
    link = directory / "link"
    if link.is_symlink() or link.exists():
        link.unlink()
    os.symlink("/etc/passwd", link)


def selftest(expect_network: bool, work_bytes: int = 0) -> int:
    """Check the container from the inside and print one JSON object with the findings."""
    status = Path("/proc/self/status").read_text(encoding="utf-8")
    fields = dict(line.split(":\t", 1) for line in status.splitlines() if ":\t" in line)
    checks: dict[str, Any] = {}
    checks["not root"] = os.getuid() != 0 and os.geteuid() != 0
    checks["no capability"] = all(
        int(fields.get(name, "1"), 16) == 0 for name in ("CapEff", "CapPrm", "CapBnd", "CapInh")
    )
    checks["no new privileges"] = fields.get("NoNewPrivs", "0").strip() == "1"
    checks["no AWS credential in the environment"] = not any(
        name.startswith("AWS_") or "TOKEN" in name or "SECRET" in name for name in os.environ
    )
    checks["no proxy setting in the environment"] = not any(
        "proxy" in name.lower() for name in os.environ
    )
    checks["work volume is a tmpfs within its limit"] = work_is_capped(work_bytes)
    # a directory the sample account cannot even look into is as good as absent for it
    checks["no AWS configuration directory"] = not any(
        os.path.exists(os.path.join(home, ".aws"))
        for home in ("/root", "/work/home", os.environ.get("HOME", "/"))
    )
    try:
        (SAMPLE / ".threatcode-write-test").write_text("x", encoding="utf-8")
        checks["sample is read-only"] = False
    except OSError:
        checks["sample is read-only"] = True
    try:
        Path("/usr/local/bin/.threatcode-write-test").write_text("x", encoding="utf-8")
        checks["root filesystem is read-only"] = False
    except OSError:
        checks["root filesystem is read-only"] = True

    detail = {}
    public, detail["registry.npmjs.org:443"] = can_connect("registry.npmjs.org", 443)
    checks["public HTTPS " + ("reachable" if expect_network else "unreachable")] = (
        public is expect_network
    )
    private_targets = [("169.254.169.254", 80), ("10.0.0.1", 443), ("192.168.1.1", 443)]
    gateway = default_gateway()
    if gateway:
        private_targets += [(gateway, 80), (gateway, 443), (gateway, 22)]
    try:
        host = socket.gethostbyname("host.docker.internal")
        private_targets += [(host, 80), (host, 443), (host, 22), (host, 8080)]
    except OSError:
        pass
    reached = []
    for address, port in private_targets:
        connected, why = can_connect(address, port, timeout=2.0)
        detail[f"{address}:{port}"] = why
        # "connection refused" means a host was reached and answered. The firewall of
        # the dependency phase answers "no route to host" instead, and a container
        # without a network "network is unreachable".
        if connected or "ConnectionRefusedError" in why:
            reached.append(f"{address}:{port}")
    checks["host, local network and metadata addresses unreachable"] = not reached
    plain, detail["example.com:80"] = can_connect("example.com", 80, timeout=3.0)
    checks["plain HTTP unreachable"] = not plain
    # a public IPv6 address on port 443, which IPv4 rules would let through
    six, detail["[2606:4700:4700::1111]:443"] = can_connect("2606:4700:4700::1111", 443, 3.0)
    checks["IPv6 unreachable"] = not six
    if expect_network:
        try:
            disabled = (
                Path("/proc/sys/net/ipv6/conf/all/disable_ipv6").read_text(encoding="utf-8").strip()
            )
        except OSError:
            disabled = ""
        checks["IPv6 is disabled"] = disabled == "1"
    else:
        try:
            with StsStandIn():
                answered, detail["sts stand-in"] = can_connect(STS_HOST, STS_PORT, 2.0)
        except OSError as error:
            answered, detail["sts stand-in"] = False, str(error)
        checks["STS stand-in answers on the loopback"] = answered
    try:
        leave_files_for_the_host()
        checks["output directory is writable"] = True
    except OSError:
        checks["output directory is writable"] = False
    print(json.dumps({"passed": all(checks.values()), "checks": checks, "detail": detail}))
    return 0 if all(checks.values()) else 1


# -- Entry -------------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("deps", "synth"):
        command = commands.add_parser(name)
        command.add_argument("--kind", choices=["cdk", "terraform"], required=True)
        command.add_argument("--unit", required=True, help="path of the unit inside the sample")
    test = commands.add_parser("selftest")
    test.add_argument("--expect-network", action="store_true")
    test.add_argument("--work-bytes", type=int, default=0)
    arguments = parser.parse_args(argv)

    OUT.mkdir(parents=True, exist_ok=True)
    if arguments.command == "selftest":
        return selftest(arguments.expect_network, arguments.work_bytes)

    phases = {
        ("deps", "cdk"): deps_cdk,
        ("deps", "terraform"): deps_terraform,
        ("synth", "cdk"): synth_cdk,
        ("synth", "terraform"): synth_terraform,
    }
    try:
        if arguments.command == "deps":
            copy_sample()
        phases[(arguments.command, arguments.kind)](arguments.unit)
    except Finished as finished:
        inputs: list[str] = []
        if finished.state == SYNTHESIZED:
            inputs = (
                sorted(
                    path.relative_to(OUT).as_posix()
                    for path in (OUT / "cdk.out").rglob("*.template.json")
                )
                if arguments.kind == "cdk"
                else ["plan.json"]
            )
        write_outcome(finished.state, finished.text, inputs, finished.notes)
        return 0
    except Exception as error:  # noqa: BLE001 - whatever happens, the unit gets its one state
        write_outcome(FAILED, shorten(f"the runner failed: {type(error).__name__}: {error}"))
        return 0
    # the dependency phase ended without an outcome: the synth phase is next
    return 0


if __name__ == "__main__":
    sys.exit(main())

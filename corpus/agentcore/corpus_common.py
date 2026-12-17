"""What the corpus scripts share: the manifest, its checks, and where things live.

The corpus is a list of public repositories that hold Amazon Bedrock AgentCore
infrastructure as code, each pinned to one commit, and the units of IaC inside
them. ``manifest.json`` is that list. The scripts beside this module read it:

- ``corpus_fetch.py`` clones each repository at its pin into a cache outside git;
- ``corpus_synthesize.py`` turns CDK apps and Terraform root modules into scanner
  input, inside a container;
- ``corpus_run.py`` scans every scanner input and writes a summary;
- ``corpus_label.py`` draws the sample of findings to label and computes the
  precision estimate.

This module starts no process and opens no connection. It uses the standard
library only, and nothing in it reads a file of a downloaded repository.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Final
from urllib.parse import urlsplit

CORPUS_DIR: Final = Path(__file__).resolve().parent
REPO_ROOT: Final = CORPUS_DIR.parents[1]
MANIFEST_PATH: Final = CORPUS_DIR / "manifest.json"
SCHEMA_PATH: Final = CORPUS_DIR / "manifest.schema.json"

# Where clones and synthesized output go when --cache is not given: beside the
# checkout, never inside it, so that nothing downloaded can end up in git.
CACHE_ENV: Final = "THREATCODE_CORPUS_CACHE"
DEFAULT_CACHE: Final = REPO_ROOT.parent / ".corpus-cache"

# The only host a repository is ever fetched from.
ALLOWED_HOST: Final = "github.com"

KIND_CDK: Final = "cdk-app"
KIND_TERRAFORM: Final = "terraform-root-module"
KIND_CLOUDFORMATION: Final = "cloudformation-template"
KIND_SAM: Final = "sam-template"

METHOD_AS_IS: Final = "as-is"
METHOD_CDK: Final = "cdk-synth"
METHOD_TERRAFORM: Final = "terraform-plan"

# How a unit of each kind becomes scanner input.
METHOD_OF_KIND: Final[Mapping[str, str]] = {
    KIND_CDK: METHOD_CDK,
    KIND_TERRAFORM: METHOD_TERRAFORM,
    KIND_CLOUDFORMATION: METHOD_AS_IS,
    KIND_SAM: METHOD_AS_IS,
}

# The state every unit ends in, exactly one of these.
STATE_AS_IS: Final = "as_is"
STATE_SYNTHESIZED: Final = "synthesized"
STATE_SKIPPED: Final = "skipped"
STATE_FAILED: Final = "failed"
STATES: Final = (STATE_AS_IS, STATE_SYNTHESIZED, STATE_SKIPPED, STATE_FAILED)
# The states that leave something to scan.
SCANNABLE_STATES: Final = (STATE_AS_IS, STATE_SYNTHESIZED)

_COMMIT: Final = re.compile(r"[0-9a-f]{40}")
_REPO_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+")
_UNSAFE_IN_ID: Final = re.compile(r"[^A-Za-z0-9._-]+")


class CorpusError(Exception):
    """The manifest, the cache or a request is not what the corpus scripts accept."""


class RefusedError(CorpusError):
    """A repository URL that the corpus scripts will not fetch."""


# -- The schema check ------------------------------------------------------------------

# Keywords that say something about a schema and nothing about an instance.
_ANNOTATIONS: Final = frozenset(
    {"$schema", "$id", "$defs", "$comment", "title", "description", "examples", "default"}
)
_KEYWORDS: Final = frozenset(
    {
        "$ref",
        "type",
        "enum",
        "const",
        "pattern",
        "minLength",
        "maxLength",
        "minimum",
        "maximum",
        "items",
        "minItems",
        "uniqueItems",
        "properties",
        "required",
        "additionalProperties",
    }
)


def _is_type(value: Any, name: str) -> bool:
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "null":
        return value is None
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    raise CorpusError(f"the schema names a type this check does not know: {name!r}")


def _resolve(schema: Mapping[str, Any], root: Mapping[str, Any]) -> Mapping[str, Any]:
    seen: set[str] = set()
    while "$ref" in schema:
        ref = schema["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/$defs/") or ref in seen:
            raise CorpusError(f"the schema holds a reference this check does not follow: {ref!r}")
        seen.add(ref)
        target = root.get("$defs", {}).get(ref[len("#/$defs/") :])
        if not isinstance(target, dict):
            raise CorpusError(f"the schema refers to a definition it does not hold: {ref!r}")
        schema = target
    return schema


def schema_errors(
    instance: Any,
    schema: Mapping[str, Any],
    *,
    root: Mapping[str, Any] | None = None,
    where: str = "$",
) -> list[str]:
    """Check ``instance`` against a JSON Schema and return what is wrong, one line each.

    The check covers the part of JSON Schema that ``manifest.schema.json`` uses and
    raises ``CorpusError`` on any other keyword, so that a keyword it would ignore can
    never make a schema look stricter than it is. A reference is followed only to
    ``#/$defs/<name>`` of the same schema.
    """
    root = schema if root is None else root
    schema = _resolve(schema, root)
    unknown = set(schema) - _KEYWORDS - _ANNOTATIONS
    if unknown:
        raise CorpusError(f"the schema uses keywords this check does not know: {sorted(unknown)}")

    errors: list[str] = []
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is_type(instance, name) for name in names):
            return [f"{where}: expected {' or '.join(names)}, found {type(instance).__name__}"]
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{where}: expected {schema['const']!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{where}: {instance!r} is not one of {schema['enum']}")

    if isinstance(instance, str):
        errors += _string_errors(instance, schema, where)
    elif isinstance(instance, (int, float)) and not isinstance(instance, bool):
        errors += _number_errors(instance, schema, where)
    elif isinstance(instance, list):
        errors += _list_errors(instance, schema, root, where)
    elif isinstance(instance, dict):
        errors += _object_errors(instance, schema, root, where)
    return errors


def _string_errors(instance: str, schema: Mapping[str, Any], where: str) -> list[str]:
    errors = []
    if "pattern" in schema and re.search(schema["pattern"], instance) is None:
        errors.append(f"{where}: {instance!r} does not match {schema['pattern']!r}")
    if len(instance) < schema.get("minLength", 0):
        errors.append(f"{where}: shorter than {schema['minLength']} characters")
    if "maxLength" in schema and len(instance) > schema["maxLength"]:
        errors.append(f"{where}: longer than {schema['maxLength']} characters")
    return errors


def _number_errors(instance: float, schema: Mapping[str, Any], where: str) -> list[str]:
    errors = []
    if "minimum" in schema and instance < schema["minimum"]:
        errors.append(f"{where}: less than {schema['minimum']}")
    if "maximum" in schema and instance > schema["maximum"]:
        errors.append(f"{where}: more than {schema['maximum']}")
    return errors


def _list_errors(
    instance: list[Any], schema: Mapping[str, Any], root: Mapping[str, Any], where: str
) -> list[str]:
    errors = []
    if len(instance) < schema.get("minItems", 0):
        errors.append(f"{where}: fewer than {schema['minItems']} items")
    if schema.get("uniqueItems"):
        seen = [json.dumps(item, sort_keys=True) for item in instance]
        if len(set(seen)) != len(seen):
            errors.append(f"{where}: holds the same item twice")
    if "items" in schema:
        for index, item in enumerate(instance):
            errors += schema_errors(item, schema["items"], root=root, where=f"{where}[{index}]")
    return errors


def _object_errors(
    instance: dict[str, Any], schema: Mapping[str, Any], root: Mapping[str, Any], where: str
) -> list[str]:
    errors = []
    properties = schema.get("properties", {})
    for name in schema.get("required", []):
        if name not in instance:
            errors.append(f"{where}: {name!r} is missing")
    extra = schema.get("additionalProperties", True)
    for name, value in instance.items():
        if name in properties:
            errors += schema_errors(value, properties[name], root=root, where=f"{where}.{name}")
        elif extra is False:
            errors.append(f"{where}: {name!r} is not a property the schema knows")
        elif isinstance(extra, dict):
            errors += schema_errors(value, extra, root=root, where=f"{where}.{name}")
    return errors


# -- Paths inside a repository ------------------------------------------------------------


def is_safe_relative_path(path: str) -> bool:
    """Whether ``path`` names something inside a repository and nothing outside it.

    A path the manifest may hold is relative, uses ``/`` and has no empty, ``.`` or
    ``..`` segment; ``.`` alone means the whole repository.
    """
    if path == ".":
        return True
    if not path or "\\" in path or "\0" in path or path.startswith("/"):
        return False
    return all(part not in ("", ".", "..") for part in path.split("/"))


def unit_id(kind: str, path: str) -> str:
    """The id of a unit: readable, safe as a directory name, unique for a kind and path."""
    readable = _UNSAFE_IN_ID.sub("_", path.replace("/", "__")).strip("._") or "root"
    digest = hashlib.sha256(f"{kind}\0{path}".encode()).hexdigest()[:8]
    return f"{kind}--{readable[:80]}--{digest}"


# -- The manifest ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Unit:
    """One unit of infrastructure as code inside a repository."""

    repository: str
    id: str
    path: str
    kind: str
    method: str
    checkout: tuple[str, ...]
    data: Mapping[str, Any]

    @property
    def outcome(self) -> Mapping[str, Any] | None:
        found = self.data.get("outcome")
        return found if isinstance(found, dict) else None

    @property
    def key(self) -> str:
        """The repository id and the unit id, as one string for messages and tables."""
        return f"{self.repository}:{self.id}"


@dataclass(frozen=True)
class Repository:
    """One pinned repository of the manifest."""

    id: str
    url: str
    commit: str
    units: tuple[Unit, ...]
    data: Mapping[str, Any]

    @property
    def owner(self) -> str:
        return self.id.split("/", 1)[0]

    @property
    def name(self) -> str:
        return self.id.split("/", 1)[1]

    @property
    def checkout(self) -> tuple[str, ...]:
        """The paths of the repository that the units need, without repeats, sorted.

        ``("." ,)`` when any unit needs the whole repository.
        """
        wanted = sorted({path for unit in self.units for path in unit.checkout})
        return (".",) if "." in wanted else tuple(wanted)


@dataclass(frozen=True)
class Manifest:
    """The manifest, read and checked."""

    path: Path
    data: Mapping[str, Any]
    repositories: tuple[Repository, ...]

    def repository(self, repo_id: str) -> Repository:
        for repo in self.repositories:
            if repo.id == repo_id:
                return repo
        raise CorpusError(f"the manifest has no repository {repo_id!r}")

    def units(self) -> Iterator[Unit]:
        for repo in self.repositories:
            yield from repo.units

    @property
    def urls(self) -> frozenset[str]:
        return frozenset(repo.url for repo in self.repositories)


def load_schema(path: Path = SCHEMA_PATH) -> dict[str, Any]:
    loaded = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise CorpusError(f"{path.name} is not a JSON object")
    return loaded


def repository_url(repo_id: str) -> str:
    """The one URL a repository id stands for."""
    return f"https://{ALLOWED_HOST}/{repo_id}"


def url_errors(url: str) -> list[str]:
    """What stops ``url`` from being a repository URL the corpus scripts fetch.

    Accepted: ``https://github.com/<owner>/<name>`` and nothing else. No other scheme
    or host, no user name, password or port, no query or fragment, and no path beyond
    owner and name.
    """
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return [f"{url!r} is not a URL"]
    errors = []
    if parts.scheme != "https":
        errors.append(f"{url!r}: only https is fetched")
    if parts.hostname != ALLOWED_HOST or parts.netloc != ALLOWED_HOST:
        errors.append(f"{url!r}: the host is not exactly {ALLOWED_HOST}")
    if parts.username is not None or parts.password is not None or port is not None:
        errors.append(f"{url!r}: a URL with a user, a password or a port is not fetched")
    if parts.query or parts.fragment:
        errors.append(f"{url!r}: a URL with a query or a fragment is not fetched")
    if _REPO_ID.fullmatch(parts.path.lstrip("/")) is None or parts.path.endswith(".git"):
        errors.append(f"{url!r}: the path is not /<owner>/<name>")
    return errors


def manifest_errors(data: Any, schema: Mapping[str, Any] | None = None) -> list[str]:
    """Everything wrong with a manifest: against the schema, then what a schema cannot say."""
    errors = schema_errors(data, load_schema() if schema is None else schema)
    if errors:
        return errors
    errors = unsafe_text_errors(data)
    if errors:
        return errors

    organizations = set(data["search"]["organizations"])
    excluded = {entry["id"] for entry in data.get("excluded", [])}
    seen_repos: set[str] = set()
    for repo in data["repositories"]:
        repo_id = repo["id"]
        where = f"repository {repo_id}"
        if repo_id in seen_repos:
            errors.append(f"{where}: listed twice")
        seen_repos.add(repo_id)
        if repo_id in excluded:
            errors.append(f"{where}: both in the corpus and excluded")
        errors += [f"{where}: {error}" for error in url_errors(repo["url"])]
        if repo["url"] != repository_url(repo_id):
            errors.append(f"{where}: the url is not {repository_url(repo_id)}")
        if repo_id.split("/", 1)[0] not in organizations:
            errors.append(f"{where}: its organization is not one the search covers")
        seen_units: set[str] = set()
        for unit in repo["units"]:
            there = f"{where}, unit {unit['path']}"
            if unit["id"] != unit_id(unit["kind"], unit["path"]):
                errors.append(f"{there}: the id is not {unit_id(unit['kind'], unit['path'])}")
            if unit["id"] in seen_units:
                errors.append(f"{there}: listed twice")
            seen_units.add(unit["id"])
            for path in [unit["path"], *unit["checkout"]]:
                if not is_safe_relative_path(path):
                    errors.append(f"{there}: {path!r} is not a path inside the repository")
            if unit["path"] == "." and unit["kind"] in (KIND_CLOUDFORMATION, KIND_SAM):
                errors.append(f"{there}: a template is a file, not the repository root")
            method = METHOD_OF_KIND[unit["kind"]]
            if unit["input"]["method"] != method:
                errors.append(f"{there}: a {unit['kind']} becomes scanner input by {method}")
            errors += [f"{there}: {error}" for error in _outcome_errors(unit, method)]
    return errors


def _outcome_errors(unit: Mapping[str, Any], method: str) -> list[str]:
    outcome = unit.get("outcome")
    if outcome is None:
        return []
    return outcome_errors(outcome, method)


def outcome_errors(outcome: Mapping[str, Any], method: str) -> list[str]:
    """What is wrong with an outcome that the schema allows, for a unit of ``method``."""
    state = outcome["state"]
    errors = unsafe_text_errors(outcome)
    if (state == STATE_AS_IS) != (method == METHOD_AS_IS) and state in SCANNABLE_STATES:
        errors.append(f"state {state} does not go with {method}")
    if state in SCANNABLE_STATES and not outcome.get("inputs"):
        errors.append(f"state {state} needs at least one scanner input")
    if state not in SCANNABLE_STATES and outcome.get("inputs"):
        errors.append(f"state {state} has no scanner input")
    if state == STATE_SKIPPED and not outcome.get("reason"):
        errors.append("a skipped unit needs its reason")
    if state == STATE_FAILED and not outcome.get("error"):
        errors.append("a failed unit needs its error text")
    for path in outcome.get("inputs", []):
        if not is_safe_relative_path(path) or path == ".":
            errors.append(f"scanner input {path!r} is not a relative file path")
    return errors


def parse_manifest(data: Any, path: Path = MANIFEST_PATH) -> Manifest:
    """Check ``data`` and return it as a ``Manifest``.

    Raises:
        CorpusError: listing everything that is wrong, when anything is.
    """
    errors = manifest_errors(data)
    if errors:
        raise CorpusError(f"{path.name} is not a valid manifest:\n  " + "\n  ".join(errors))
    repositories = []
    for repo in data["repositories"]:
        units = tuple(
            Unit(
                repository=repo["id"],
                id=unit["id"],
                path=unit["path"],
                kind=unit["kind"],
                method=unit["input"]["method"],
                checkout=tuple(unit["checkout"]),
                data=unit,
            )
            for unit in repo["units"]
        )
        repositories.append(
            Repository(
                id=repo["id"], url=repo["url"], commit=repo["commit"], units=units, data=repo
            )
        )
    return Manifest(path=path, data=data, repositories=tuple(repositories))


def load_manifest(path: Path = MANIFEST_PATH) -> Manifest:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as error:
        raise CorpusError(f"{path} cannot be read as JSON: {error}") from error
    try:
        return parse_manifest(data, path)
    except RecursionError as error:
        raise CorpusError(f"{path.name} is nested too deeply to be checked") from error


def render_manifest(data: Mapping[str, Any]) -> str:
    """The text of a manifest file: stable, two-space indented, one trailing newline."""
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def check_fetchable(url: str, manifest: Manifest) -> Repository:
    """Return the repository ``url`` stands for, or refuse.

    Raises:
        RefusedError: when ``url`` is not a GitHub repository URL of the accepted shape, or
            is not, character for character, a URL of the manifest.
    """
    errors = url_errors(url)
    if errors:
        raise RefusedError("; ".join(errors))
    for repo in manifest.repositories:
        if repo.url == url:
            if _COMMIT.fullmatch(repo.commit) is None:
                raise RefusedError(f"{url!r}: the manifest pins no full commit id")
            return repo
    raise RefusedError(f"{url!r} is not a repository of the manifest")


# -- The cache -------------------------------------------------------------------------------


@dataclass(frozen=True)
class Cache:
    """Where clones, synthesized output and scan results live, outside git."""

    root: Path

    def worktree(self, repo: Repository) -> Path:
        """The files of a repository at its pin: what a container sees, read-only."""
        return self.root / "repos" / repo.owner / repo.name

    def git_dir(self, repo: Repository) -> Path:
        """The git data of a clone, kept apart from the files so that it is never mounted."""
        return self.root / "git" / repo.owner / f"{repo.name}.git"

    def output(self, unit: Unit) -> Path:
        """What synthesis wrote for a unit: its outcome, its log and its scanner input."""
        owner, name = unit.repository.split("/", 1)
        return self.root / "out" / owner / name / unit.id

    def scan(self, unit: Unit) -> Path:
        """The scan result file of a unit."""
        owner, name = unit.repository.split("/", 1)
        return self.root / "scan" / owner / name / f"{unit.id}.json"

    @property
    def fetch_record(self) -> Path:
        return self.root / "fetch.json"

    @property
    def summary(self) -> Path:
        return self.root / "scan" / "summary.json"


def cache_from(argument: str | None) -> Cache:
    """The cache named on the command line, else by the environment, else the default.

    Raises:
        CorpusError: when the cache would be inside the checkout, where git could see it.
    """
    chosen = argument or os.environ.get(CACHE_ENV) or str(DEFAULT_CACHE)
    root = Path(chosen).expanduser().resolve()
    if root == REPO_ROOT or REPO_ROOT in root.parents:
        raise CorpusError(f"the cache must be outside the checkout, and {root} is inside it")
    return Cache(root)


def scanner_inputs(cache: Cache, manifest: Manifest, unit: Unit) -> list[Path]:
    """The files to scan for a unit, from its recorded outcome; empty when it has none.

    A template used as it is lies in the clone. Synthesized input lies in the output
    directory of the unit.
    """
    outcome = unit.outcome
    if outcome is None or outcome["state"] not in SCANNABLE_STATES:
        return []
    if outcome["state"] == STATE_AS_IS:
        base = cache.worktree(manifest.repository(unit.repository))
    else:
        base = cache.output(unit)
    return [base.joinpath(*PurePosixPath(path).parts) for path in outcome["inputs"]]


def directory_size(path: Path) -> int:
    """The bytes the files under ``path`` hold, links not followed; 0 when it is absent."""
    total = 0
    for directory, _names, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += os.lstat(os.path.join(directory, name)).st_size
            except OSError:
                continue
    return total


# -- Text that came from a container or a downloaded repository ---------------------------

# The code points a text that this tooling writes or prints never holds: lone
# surrogates (what invalid UTF-8 becomes under ``surrogateescape``, and what a JSON
# ``\udXXX`` escape gives), C0 controls other than tab and newline (a carriage return
# included), DEL, C1 controls, the bidirectional controls, the line and paragraph
# separators and the byte order mark. They are named one by one, not by Unicode
# category, so that the set is the same on every Python version.
_UNSAFE_TEXT: Final = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029"
    "\u202a-\u202e\u2066-\u2069\ufeff\ud800-\udfff]"
)
REPLACEMENT: Final = "\ufffd"


def is_safe_text(text: str) -> bool:
    """Whether ``text`` can be written as UTF-8 and printed without steering a terminal."""
    return _UNSAFE_TEXT.search(text) is None


def is_safe_name(text: str) -> bool:
    """Whether ``text`` is printable text with no tab or newline either: what a file
    name that the host writes may be."""
    return is_safe_text(text) and "\t" not in text and "\n" not in text


def safe_text(text: str) -> str:
    """``text`` with every code point that ``is_safe_text`` refuses replaced by U+FFFD,
    except a carriage return, which becomes a newline: it cannot then move the cursor
    back over what a line has printed."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n")
    return _UNSAFE_TEXT.sub(REPLACEMENT, lines)


def safe_json(value: Any) -> Any:
    """A parsed JSON value with ``safe_text`` applied to every string, keys included.

    This is what text from a container or a downloaded repository goes through where
    it is read, before anything of it is cached, written or printed.

    Raises:
        RecursionError: when the value is nested too deeply.
    """
    if isinstance(value, str):
        return safe_text(value)
    if isinstance(value, list):
        return [safe_json(item) for item in value]
    if isinstance(value, dict):
        return {safe_text(str(key)): safe_json(item) for key, item in value.items()}
    return value


def unsafe_text_errors(value: Any, where: str = "$") -> list[str]:
    """Where a parsed JSON value holds a string that ``is_safe_text`` refuses."""
    if isinstance(value, str):
        return [] if is_safe_text(value) else [f"{where}: holds a control or surrogate character"]
    errors: list[str] = []
    if isinstance(value, list):
        for index, item in enumerate(value):
            errors += unsafe_text_errors(item, f"{where}[{index}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            if not is_safe_text(str(key)):
                errors.append(f"{where}: a key holds a control or surrogate character")
            errors += unsafe_text_errors(item, f"{where}.{safe_text(str(key))}")
    return errors


def tail(text: str, limit: int) -> str:
    """The last ``limit`` characters of ``text``, marked when something was cut."""
    return text if len(text) <= limit else "[...] " + text[-limit:]


def utc_date() -> str:
    """Today's date in UTC as ``YYYY-MM-DD``."""
    return time.strftime("%Y-%m-%d", time.gmtime())

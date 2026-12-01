"""The rules that say which units of infrastructure as code a repository holds.

``manifest.json`` lists, for every repository, its units: CloudFormation and SAM
templates, CDK apps and Terraform root modules that declare AgentCore resources. This
module is how that list was made. ``corpus_discover.py units OWNER/NAME`` reads the
files of a repository through git and prints the manifest entry these rules give, for
a person to review and add to the manifest.

The rules, which ``README.md`` also states:

- a template is a file with a ``Resources`` key in which a resource has an
  ``AWS::BedrockAgentCore::`` type; it is a SAM template when it declares the
  serverless transform;
- a CDK app is a directory with a ``cdk.json`` where a source file of that directory,
  outside any nested CDK app, names an AgentCore construct library;
- a Terraform root module is a directory with ``.tf`` files that no other directory
  uses as a local module, where it or a local module it calls declares an AgentCore
  resource, or where it calls a registry module with ``agentcore`` in its source;
- tests, snapshots, fixtures and generated output are not units, and a template inside
  a CDK app directory belongs to that app.

Everything here works on file names and file contents held in memory. Nothing is
executed, and this module starts no process and opens no connection.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

import corpus_common as common

TEMPLATE_SUFFIXES: Final = (".yaml", ".yml", ".json", ".template", ".cfn", ".cform")
CODE_SUFFIXES: Final = (".ts", ".py", ".js", ".mjs", ".cjs", ".java", ".cs", ".go", ".mts", ".tsx")
SKIPPED_DIRECTORIES: Final = frozenset(
    {"node_modules", ".git", "cdk.out", ".terraform", "dist", "site-packages"}
)
SKIPPED_FILES: Final = frozenset(
    {"package-lock.json", "tsconfig.json", "yarn.lock", "pnpm-lock.yaml", "cdk.context.json"}
)
# A repository larger than this, by GitHub's count, is checked out in part.
LARGE_REPOSITORY_KB: Final = 40_000

# What is not a sample: tests, snapshots, fixtures, and output that was generated.
NOT_A_SAMPLE: Final = re.compile(
    r"(^|/)(__snapshots__|__fixtures__|fixtures?|snapshots?|tests?|testdata|test-data|e2e"
    r"|integ|integration[-_]tests?|cdk\.out|node_modules)(/|$)"
    r"|\.snap$|\.test\.[a-z]+$|\.spec\.[a-z]+$|(^|/)test_[^/]+\.py$|[^/]+_test\.(py|go)$"
    r"|\.baseline\.json$",
    re.I,
)

_RESOURCES_KEY: Final = re.compile(rb'(^|\n)\s*"?Resources"?\s*:')
_DECLARES: Final = re.compile(rb"\"?Type\"?\s*:\s*\"?'?AWS::BedrockAgentCore::")
_SAM: Final = b"AWS::Serverless-2016-10-31"
_LOCAL_SOURCE: Final = re.compile(r'source\s*=\s*"(\.{1,2}/[^"]*|\.{1,2})"')
_ANY_SOURCE: Final = re.compile(r'source\s*=\s*"([^"]+)"')
_REGISTRY_MODULE: Final = re.compile(r"^(?:[\w.-]+/){2}[\w.-]+(?://.*)?$|^git::|^github\.com/")
_PROVIDER_SOURCE: Final = re.compile(r"[a-z0-9-]+/[a-z0-9-]+")
_RELATIVE: Final = re.compile(r"""["'`]((?:\.\./)+[^"'`$\s{}]*|\.\.)["'`]""")
_PATH_MODULE: Final = re.compile(r"""\$\{path\.(?:module|root|cwd)\}/((?:\.\./)+[^"'$\s{}]*)""")
_BUILD_OUTPUT: Final = re.compile(r"(^|/)(node_modules|dist|coverage|cdk\.out|\.build|build)(/|$)")
_LICENCE_NAMES: Final = ("LICENSE", "LICENCE", "COPYING")


def directory_of(path: str) -> str:
    return posixpath.dirname(path) or "."


def inside(path: str, directory: str) -> bool:
    """Whether ``path`` is below ``directory`` (everything is below ``.``)."""
    return directory == "." or path.startswith(directory + "/")


def resolve(base: str, relative: str) -> str | None:
    """``relative`` seen from the directory ``base``, or ``None`` when it leaves the
    repository."""
    joined = posixpath.normpath(posixpath.join("" if base == "." else base, relative))
    if joined.startswith(".."):
        return None
    return joined or "."


def is_read(path: str, has_cdk_app: bool) -> bool:
    """Whether a file is read to identify units."""
    parts = path.split("/")
    if SKIPPED_DIRECTORIES & set(parts[:-1]):
        return False
    lowered, name = path.lower(), parts[-1]
    return (
        lowered.endswith((".tf", ".tfvars", ".tfvars.example", ".tfvars.json"))
        or "tfvars" in lowered
        or name in ("cdk.json", "package.json", "pyproject.toml")
        or (name.startswith("requirements") and name.endswith(".txt"))
        or ("/" not in path and name.upper().startswith(_LICENCE_NAMES))
        or (lowered.endswith(TEMPLATE_SUFFIXES) and name not in SKIPPED_FILES)
        or (has_cdk_app and lowered.endswith(CODE_SUFFIXES))
    )


def cdk_directories(paths: Sequence[str]) -> list[str]:
    """The directories that hold a ``cdk.json``."""
    return sorted(
        directory_of(path)
        for path in paths
        if posixpath.basename(path) == "cdk.json" and not SKIPPED_DIRECTORIES & set(path.split("/"))
    )


def licence_of(text: str) -> str:
    """The SPDX name of a licence text, for the licences AWS samples use."""
    flat = " ".join(text.split())
    if "MIT No Attribution" in flat:
        return "MIT-0"
    if "Apache License" in flat and "Version 2.0" in flat:
        return "Apache-2.0"
    if "Permission is hereby granted, free of charge" in flat:
        notice = "The above copyright notice and this permission notice shall be included"
        return "MIT" if notice in flat else "MIT-0"
    if "Amazon Software License" in flat:
        return "LicenseRef-Amazon-Software-License"
    return "NOASSERTION"


def cdk_language(app: str) -> str:
    if re.search(r"\bmvn\b|gradle|\bjava\b", app):
        return "java"
    if "dotnet" in app:
        return "csharp"
    if re.search(r"\bgo (run|mod)\b", app):
        return "go"
    if re.search(r"python|\buv run\b|\.py\b", app):
        return "python"
    if re.search(r"ts-node|tsx|\.ts\b", app):
        return "typescript"
    return "javascript"


def _references(text: str, bases: Sequence[str], unit: str) -> set[str]:
    """The paths outside ``unit`` that ``text`` points at with ``../``, seen from each
    of ``bases``."""
    found = set()
    for relative in [*_PATH_MODULE.findall(text), *_RELATIVE.findall(text)]:
        for base in bases:
            target = resolve(base, relative)
            if target is not None and target != unit and not inside(target, unit):
                found.add(target)
    return found


def needed_outside(references: Sequence[str], unit: str) -> list[str]:
    """The referenced paths worth checking out: inside the repository, not an ancestor
    of the unit, and not build output."""
    kept = []
    for reference in references:
        if reference in (".", "") or reference == unit or inside(reference, unit):
            continue
        if unit.startswith(reference + "/") or not common.is_safe_relative_path(reference):
            continue
        if _BUILD_OUTPUT.search(reference):
            continue
        kept.append(reference)
    return sorted(set(kept))


def _unit(kind: str, path: str, evidence: Sequence[str], checkout: Sequence[str]) -> dict[str, Any]:
    return {
        "id": common.unit_id(kind, path),
        "path": path,
        "kind": kind,
        "input": {"method": common.METHOD_OF_KIND[kind]},
        "checkout": list(checkout),
        "agentcore": sorted(set(evidence)),
    }


def template_units(
    blobs: Mapping[str, bytes], patterns: Mapping[str, re.Pattern[bytes]], apps: Sequence[str]
) -> list[dict[str, Any]]:
    units = []
    for path, data in blobs.items():
        if not path.lower().endswith(TEMPLATE_SUFFIXES):
            continue
        types = sorted({found.decode() for found in patterns["cloudformation"].findall(data)})
        if not types or not _RESOURCES_KEY.search(data) or not _DECLARES.search(data):
            continue
        if NOT_A_SAMPLE.search(path) or any(inside(path, app) for app in apps):
            continue
        kind = common.KIND_SAM if _SAM in data else common.KIND_CLOUDFORMATION
        units.append(_unit(kind, path, types, [path]))
    return units


def cdk_units(
    blobs: Mapping[str, bytes],
    patterns: Mapping[str, re.Pattern[bytes]],
    apps: Sequence[str],
    *,
    partial: bool,
) -> list[dict[str, Any]]:
    hits = {}
    for path, data in blobs.items():
        if path.lower().endswith(CODE_SUFFIXES):
            names = sorted({found.decode() for found in patterns["cdk"].findall(data)})
            if names:
                hits[path] = names
    units = []
    for app in apps:
        nested = [other for other in apps if other != app and inside(other, app)]
        own = [
            path
            for path in hits
            if inside(path, app) and not any(path.startswith(other + "/") for other in nested)
        ]
        live = [path for path in own if not NOT_A_SAMPLE.search(path)]
        if not live:
            continue
        references: set[str] = set()
        for path, data in blobs.items():
            if not inside(path, app) or NOT_A_SAMPLE.search(path):
                continue
            if path.lower().endswith((*CODE_SUFFIXES, ".json")):
                text = data.decode("utf-8", "replace")
                references |= _references(text, (directory_of(path), app), app)
        settings = blobs.get("cdk.json" if app == "." else f"{app}/cdk.json", b"")
        try:
            command = json.loads(settings.decode("utf-8", "replace")).get("app", "")
        except (ValueError, AttributeError):
            command = ""
        checkout = ["."]
        if partial and app != ".":
            checkout = sorted({app, *needed_outside(sorted(references)[:30], app)})
            parent = app.rsplit("/", 1)[0] if "/" in app else ""
            if parent.count("/") >= 1 and any(
                inside(path, parent) and path != app for path in checkout
            ):
                # the app uses its sibling directories: take the directory above it whole
                checkout = sorted({parent, *[p for p in checkout if not inside(p, parent)]})
            if app.endswith("/agentcore/cdk"):
                # an AgentCore CLI project: the app reads ../agentcore.json and packages ../../app
                project = app.rsplit("/", 2)[0]
                checkout = sorted(
                    {project, *[p for p in checkout if not inside(p, project) and p != app]}
                )
        unit = _unit(common.KIND_CDK, app, [name for path in live for name in hits[path]], checkout)
        unit["input"]["language"] = cdk_language(str(command))
        units.append(unit)
    return units


def _outside_references(directory: str, files: Mapping[str, str]) -> set[str]:
    """The directories outside ``directory`` that its files name by a relative path."""
    references: set[str] = set()
    for path, body in files.items():
        for relative in [*_PATH_MODULE.findall(body), *_RELATIVE.findall(body)]:
            target = resolve(directory_of(path), relative)
            if target is not None and not (
                target == directory or inside(target, directory) or directory == "."
            ):
                references.add(target)
    return references


def terraform_units(
    blobs: Mapping[str, bytes], patterns: Mapping[str, re.Pattern[bytes]], *, partial: bool
) -> list[dict[str, Any]]:
    by_directory: dict[str, dict[str, str]] = {}
    for path, data in blobs.items():
        if path.endswith(".tf"):
            by_directory.setdefault(directory_of(path), {})[path] = data.decode("utf-8", "replace")
    modules: dict[str, dict[str, Any]] = {}
    referenced: set[str] = set()
    for directory, files in by_directory.items():
        text = "\n".join(files.values())
        local = set()
        for relative in _LOCAL_SOURCE.findall(text):
            target = resolve(directory, relative)
            if target is not None:
                local.add(target)
                referenced.add(target)
        remote = sorted(
            source
            for source in set(_ANY_SOURCE.findall(text))
            if not source.startswith(".")
            and "/" in source
            and not _PROVIDER_SOURCE.fullmatch(source)
        )
        references = _outside_references(directory, files)
        modules[directory] = {
            "local": sorted(local),
            "remote": remote,
            "agentcore": sorted(
                {found.decode() for found in patterns["terraform"].findall(text.encode())}
            ),
            "references": sorted(references),
        }

    def closure(directory: str, seen: set[str]) -> set[str]:
        if directory in seen or directory not in modules:
            return seen
        seen.add(directory)
        for module in modules[directory]["local"]:
            closure(module, seen)
        return seen

    units = []
    for directory in sorted(modules):
        if directory in referenced or NOT_A_SAMPLE.search(directory + "/"):
            continue
        tree = sorted(closure(directory, set()))
        declared = sorted({name for module in tree for name in modules[module]["agentcore"]})
        registry = sorted(
            {
                source
                for module in tree
                for source in modules[module]["remote"]
                if "agentcore" in source.lower() and _REGISTRY_MODULE.search(source)
            }
        )
        if not declared and not registry:
            continue
        checkout = ["."]
        if partial and directory != ".":
            outside = sorted({ref for module in tree for ref in modules[module]["references"]})
            checkout = sorted(
                {
                    directory,
                    *[module for module in tree if module != "."],
                    *needed_outside(outside, directory),
                }
            )
        evidence = [*declared, *(f"module {source}" for source in registry)]
        units.append(_unit(common.KIND_TERRAFORM, directory, evidence, checkout))
    return units


def repository_entry(
    name: str,
    commit: str,
    commit_date: str,
    paths: Sequence[str],
    blobs: Mapping[str, bytes],
    patterns: Mapping[str, re.Pattern[bytes]],
    *,
    partial: bool,
    checked: str,
) -> dict[str, Any]:
    """The manifest entry of a repository, as the rules give it: its pin, its licence
    and its units. An entry without units is one for the ``excluded`` list."""
    apps = cdk_directories(paths)
    units = [
        *template_units(blobs, patterns, apps),
        *cdk_units(blobs, patterns, apps, partial=partial),
        *terraform_units(blobs, patterns, partial=partial),
    ]
    units.sort(key=lambda unit: (unit["kind"], unit["path"]))
    licences = {
        path: licence_of(data.decode("utf-8", "replace"))
        for path, data in sorted(blobs.items())
        if "/" not in path and path.upper().startswith(_LICENCE_NAMES)
    }
    if licences:
        file, spdx = next(iter(licences.items()))
        licence: dict[str, str] = {"spdx": spdx, "file": file}
    else:
        licence = {
            "spdx": "NOASSERTION",
            "file": "",
            "note": "no licence file at the root of the repository at the pin",
        }
    return {
        "id": name,
        "url": common.repository_url(name),
        "commit": commit,
        "commit_date": commit_date,
        "license": licence,
        "checked": checked,
        "selected_by": "random-draw" if name.startswith("aws-samples/") else "organization",
        "submodules": [],
        "units": units,
    }

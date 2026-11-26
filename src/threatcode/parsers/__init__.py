"""Parser auto-detection and dispatch via pluggable registry."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from threatcode.exceptions import (
    MalformedInputError,
    NoResourcesError,
    ParseError,
    UnsupportedFormatError,
)
from threatcode.parsers.loading import load_yaml, node_budget, to_plain_tree

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from threatcode.parsers.base import BaseParser, ParsedOutput

# Reject plan files larger than 50 MB to prevent resource exhaustion
MAX_INPUT_SIZE_BYTES = 50 * 1024 * 1024


@dataclass
class ParserEntry:
    """Registry entry for a parser."""

    name: str
    detector: Callable[[Path, str, Any | None], bool]
    factory: Callable[[], BaseParser]
    extensions: frozenset[str] = field(default_factory=frozenset)
    priority: int = 100
    text_detector: Callable[[Path, str], bool] | None = None
    # The parser is given the text of the file, not the tree it was loaded into, so that
    # it decodes the file itself (the AgentCore snapshot refuses duplicate keys, which
    # the loader here would have merged)
    raw: bool = False


_REGISTRY: list[ParserEntry] = []


def register_parser(
    name: str,
    detector: Callable[[Path, str, Any | None], bool],
    factory: Callable[[], BaseParser],
    extensions: frozenset[str] | set[str] | None = None,
    priority: int = 100,
    text_detector: Callable[[Path, str], bool] | None = None,
    raw: bool = False,
) -> None:
    """Register a custom parser.

    Args:
        name: Human-readable parser name.
        detector: Function(path, content, parsed_data) → bool. Called to check if this
            parser handles the given file. `parsed_data` is the JSON/YAML-parsed dict
            if available, else None. It should answer False for a shape that is not
            its parser's input: one that raises counts as a failure of its parser for
            the file, which then fails to scan unless another parser claims it.
        factory: Callable that returns a BaseParser instance.
        extensions: File extensions this parser handles (e.g., {".yaml", ".yml"}).
        priority: Lower number = checked first. Built-in parsers use 10-30.
        text_detector: Function(path, content) → bool, for a parser that reads JSON or
            YAML. Called only for a file that could not be loaded, so that `detector`
            never saw its content: says whether the raw text looks like this parser's
            input. A file that some parser claims this way is reported as failed by
            `threatcode fs`; one that no parser claims is passed over as unrelated.
            It should err on the side of claiming; one that raises claims the file
            when no other text detector does.
        raw: The parser's ``parse`` is given the text of the file instead of the
            loaded tree; the detector still sees the tree.
    """
    entry = ParserEntry(
        name=name,
        detector=detector,
        factory=factory,
        extensions=frozenset(extensions or set()),
        priority=priority,
        text_detector=text_detector,
        raw=raw,
    )
    _REGISTRY.append(entry)
    _REGISTRY.sort(key=lambda e: e.priority)


def detect_and_parse(path: str | Path) -> ParsedOutput:
    """Auto-detect input format and parse it."""
    path = Path(path)

    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")

    file_size = path.stat().st_size
    if file_size > MAX_INPUT_SIZE_BYTES:
        if path.suffix == ".json" and _begins_as_a_snapshot(path):
            return _parse_large_snapshot(path, file_size)
        raise ParseError(
            f"Input file {path.name} is {file_size / 1024 / 1024:.1f} MB, "
            f"exceeding the {MAX_INPUT_SIZE_BYTES // 1024 // 1024} MB limit."
        )

    # utf-8-sig drops a byte order mark, which some editors, mostly on Windows, put in
    # front of UTF-8 text. It is not part of the content, and json.loads rejects it.
    content = path.read_text(encoding="utf-8-sig")

    # Pre-parse structured data if possible
    try:
        parsed_data = _load_structured(path, content)
    except MalformedInputError as e:
        # No detector can look at content that did not load; say what the text looks like
        e.looks_like = _looks_like(path, content)
        raise

    # A template with no resources is a template, not an unknown format and not a parse
    # failure: there is nothing in it to analyze. No parser claims the shape that
    # `cdk synth` writes for an empty stack, and the CloudFormation parser refuses
    # the others for the same reason, so this is decided before the parsers are tried.
    if path.suffix in _CFN_EXTENSIONS and is_cloudformation_without_resources(parsed_data):
        raise NoResourcesError(
            f"{path.name} is a CloudFormation template with no resources, so there is "
            "nothing to scan. A stack with no resources, such as an empty CDK stack, "
            "is written as such a file."
        )

    # Check registered parsers in priority order
    failures: list[str] = []
    # Whether a parser claimed the file, as against a detector that raised
    claimed = False
    for entry in _REGISTRY:
        if entry.extensions and path.suffix not in entry.extensions:
            continue
        try:
            if not entry.detector(path, content, parsed_data):
                continue
        except Exception as exc:
            # A detector that raises cannot say that the file is not its parser's input,
            # so this is a failure of that parser for this file, as a parser that raises
            # is: the error unless another parser claims the file. Passing over it would
            # make the file an unrelated one, which `threatcode fs` does not report.
            logger.debug("Detector '%s' failed for %s: %s", entry.name, path.name, exc)
            failures.append(f"{entry.name} (its detector raised {type(exc).__name__}: {exc})")
            continue
        claimed = True
        try:
            parser = entry.factory()
            if hasattr(parser, "parse_file") and parsed_data is None:
                return parser.parse_file(path)  # type: ignore[no-any-return]
            data = parsed_data if parsed_data is not None and not entry.raw else content
            return parser.parse(data, source_path=str(path))
        except UnsupportedFormatError as exc:
            # The detector recognized the file, so this must not end as "no format
            # ThreatCode reads", which a directory scan passes over: something the
            # parser loaded itself could not be read. Like any other failure of a
            # parser, it is the error unless another parser claims the file.
            logger.debug("Parser '%s' could not read %s: %s", entry.name, path.name, exc)
            failures.append(f"{entry.name} ({type(exc).__name__}: {exc})")
        except ParseError:
            raise
        except Exception as exc:
            # Another parser may still claim the file; if none does, this is the error
            logger.debug("Parser '%s' failed for %s: %s", entry.name, path.name, exc)
            failures.append(f"{entry.name} ({type(exc).__name__}: {exc})")

    if failures:
        if claimed:
            raise ParseError(
                f"{path.name} was recognized but could not be parsed: {'; '.join(failures)}"
            )
        raise ParseError(
            f"{path.name} could not be analyzed, because it could not be told whether it "
            f"is an input ThreatCode reads: {'; '.join(failures)}"
        )

    raise UnsupportedFormatError(
        f"Cannot detect format for {path.name}. "
        "Supported: terraform plan JSON, .tf files, CloudFormation YAML/JSON, "
        "Dockerfile, Kubernetes YAML, Helm charts (Chart.yaml), "
        "MCP client configs (.mcp.json, .vscode/mcp.json, claude_desktop_config.json), "
        "lockfiles (package-lock.json, requirements.txt, mix.lock, pubspec.lock, conan.lock, etc.)"
    )


def _load_structured(path: Path, content: str) -> Any:
    """Load a JSON or YAML input as a plain tree; None for any other kind of file.

    Whatever the loaders build is copied by ``to_plain_tree`` before a detector or a
    parser sees it, under a node budget scaled to the size of the file.
    """
    data: Any
    try:
        if path.suffix == ".json":
            data = _load_json(path, content)
        elif path.suffix in (".yml", ".yaml"):
            # Kubernetes manifests routinely hold several documents separated by ---.
            # One document stays a plain value; several become a list of documents.
            docs = load_yaml(content, source_name=path.name)
            return docs[0] if len(docs) == 1 else (docs or None)
        elif _is_terraform_state_name(path):
            data = _load_json_or_none(content)
        else:
            return None
        if data is None:
            return None
        return to_plain_tree(data, max_nodes=node_budget(len(content)))
    except UnsupportedFormatError:
        raise
    except ParseError as e:
        raise ParseError(f"Cannot analyze {path.name}: {e}") from e


def _looks_like(path: Path, content: str) -> str | None:
    """Name the parser whose input the raw text of an unloadable file appears to be.

    Returns None when no parser's text detector claims the file. A text detector that
    raises cannot say that the text is not its parser's input, so it claims the file
    when no other text detector does: the first such parser is named.
    """
    raised: str | None = None
    for entry in _REGISTRY:
        if entry.text_detector is None:
            continue
        if entry.extensions and path.suffix not in entry.extensions:
            continue
        try:
            if entry.text_detector(path, content):
                return entry.name
        except Exception as exc:
            logger.debug("Text detector '%s' failed for %s: %s", entry.name, path.name, exc)
            if raised is None:
                raised = entry.name
    return raised


def _load_json(path: Path, content: str) -> Any:
    try:
        return json.loads(content)
    except RecursionError as e:
        raise ParseError("JSON input is nested too deeply to load") from e
    except ValueError as e:
        # json.JSONDecodeError, or an integer literal too long for Python to convert
        data = _parse_jsonc_mcp_config(path, content)
        if data is None:
            raise MalformedInputError(f"Invalid JSON: {e}") from e
        return data


def _is_terraform_state_name(path: Path) -> bool:
    """True for terraform.tfstate, its backup and workspace state files.

    They are JSON under another extension, loaded only so that the Terraform state
    detector can name them; nothing else reads a file with these names.
    """
    return path.suffix == ".tfstate" or path.name.endswith(".tfstate.backup")


def _load_json_or_none(content: str) -> Any:
    try:
        return json.loads(content)
    except (ValueError, RecursionError):
        return None


def require_resources(parsed: ParsedOutput, path: str | Path) -> None:
    """Raise NoResourcesError when a recognized input holds no resources.

    A scan of such an input has nothing to report, and "no threats" for a file that was
    never analyzed reads like a clean result. A file scanned on its own is therefore an
    error. ``threatcode fs`` does not call this: in a directory walk, files without
    resources (a ``variables.tf``, an MCP config with no servers) are normal.

    An input whose parser states that a read did not return its answer (a gap with
    ``Gap.not_collected``, as a snapshot of a deployed account states one for each read
    that was denied, throttled, failed or cut short) is not refused for holding no
    resources: it holds none because what would have named them was not read, not
    because there is nothing. Its scan lists each such gap as not evaluated and ends
    as incomplete, so it cannot pass for a clean result.

    ``NoResourcesError`` is a ``ParseError``, so a caller that treats every parse
    failure alike needs no change, and one that wants "nothing to analyze" to pass can
    catch it by name.
    """
    if parsed.resources:
        return
    if any(gap.not_collected is not None for gap in parsed.gaps):
        return
    label = _FORMAT_LABELS.get(parsed.format_type) or f"'{parsed.format_type}' input"
    raise NoResourcesError(
        f"{Path(path).name} was recognized as {label} but holds no resources, so there "
        "is nothing to analyze. A scan of it would look clean without having checked "
        "anything."
    )


# How error messages name each built-in format (ParsedOutput.format_type)
_FORMAT_LABELS: dict[str, str] = {
    "terraform_plan": "a Terraform plan",
    "terraform_hcl": "Terraform configuration",
    "cloudformation": "a CloudFormation template",
    "kubernetes": "a Kubernetes manifest",
    "helm": "a Helm chart",
    "dockerfile": "a Dockerfile",
    "mcp_config": "an MCP client config",
    "lockfile": "a lockfile",
    "agentcore_snapshot": "an AgentCore snapshot",
}


def _parse_jsonc_mcp_config(path: Path, content: str) -> Any:
    """Parse an MCP config file that uses JSONC comments, as VS Code's mcp.json may.

    Returns None when the file is not a known MCP config name or still fails to parse.
    """
    from threatcode.parsers.mcp_config import MCP_CONFIG_FILENAMES, strip_jsonc

    if path.name not in MCP_CONFIG_FILENAMES:
        return None
    try:
        return json.loads(strip_jsonc(content))
    except json.JSONDecodeError:
        return None


# ── Built-in parser registration ──────────────────────────────────────
#
# Each parser that reads JSON or YAML has a detector, which looks at the loaded data,
# and a text detector, which looks at the raw text of a file that could not be loaded
# (see register_parser). The text detectors look for the keys the format cannot do
# without. They are meant for honest files that ThreatCode cannot load, such as a
# template with a tag it does not know or a syntax its YAML library is stricter about
# than the tool the file is written for; they claim more than the detectors do, and a
# file written to slip past them is no more hidden than one named template.txt.


def _has_json_key(content: str, key: str) -> bool:
    """True when the text holds ``"key":`` anywhere, as JSON writes a key."""
    return re.search(rf'"{re.escape(key)}"\s*:', content) is not None


def _has_top_level_yaml_key(content: str, key: str) -> bool:
    """True when a line of the text starts with ``key:``, bare or quoted.

    That is how block-style YAML writes a top-level key of a document. YAML written in
    flow style, like JSON, is covered by ``_has_json_key``.
    """
    name = re.escape(key)
    pattern = rf"""^(?:{name}|"{name}"|'{name}')\s*:"""
    return re.search(pattern, content, re.MULTILINE) is not None


def _has_key(path: Path, content: str, key: str) -> bool:
    if path.suffix == ".json":
        return _has_json_key(content, key)
    return _has_top_level_yaml_key(content, key) or _has_json_key(content, key)


def _detect_terraform_plan(path: Path, content: str, data: Any) -> bool:
    return (
        path.suffix == ".json"
        and isinstance(data, dict)
        and ("planned_values" in data or "format_version" in data)
    )


def _text_looks_like_terraform_plan(path: Path, content: str) -> bool:
    return _has_json_key(content, "planned_values") or _has_json_key(content, "resource_changes")


# A CloudFormation resource type: Org::Service::Resource, optionally a registry module
# (Org::Service::Resource::MODULE), or a custom resource (Custom::Name).
_CFN_TYPE_RE = re.compile(r"[A-Za-z0-9]+::[A-Za-z0-9]+::[A-Za-z0-9]+(::MODULE)?")
_CFN_CUSTOM_TYPE_RE = re.compile(r"Custom::[A-Za-z0-9_@-]+")
# A Type key whose value has the shape of a resource type, in YAML or JSON text
_CFN_TYPE_VALUE_RE = re.compile(
    r"""["']?Type["']?\s*:\s*["']?(?:[A-Za-z0-9]+::[A-Za-z0-9]+::[A-Za-z0-9]+|Custom::)"""
)


def _detect_cloudformation(path: Path, content: str, data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if "AWSTemplateFormatVersion" in data:
        return True
    # Require "Resources" plus at least one other CFN-specific key to avoid false positives
    if "Resources" in data and any(
        k in data for k in ("Description", "Parameters", "Outputs", "Mappings", "Conditions")
    ):
        return True
    return _has_cloudformation_resources(data.get("Resources"))


# The sections a CloudFormation template can have at its top level
_CFN_TEMPLATE_SECTIONS: frozenset[str] = frozenset(
    {
        "AWSTemplateFormatVersion",
        "Description",
        "Metadata",
        "Parameters",
        "Rules",
        "Mappings",
        "Conditions",
        "Transform",
        "Outputs",
        "Hooks",
    }
)

# The file extensions of the CloudFormation parser (see its registration below)
_CFN_EXTENSIONS: frozenset[str] = frozenset({".json", ".yml", ".yaml"})


def is_cloudformation_without_resources(data: Any) -> bool:
    """True when ``data`` is a CloudFormation template that holds no resources.

    ``cdk synth`` writes one for a stack with no resources: its standard
    ``BootstrapVersion`` parameter and ``CheckBootstrapVersion`` rule are in every stack,
    so the file has only ``Parameters``, ``Rules`` and ``Outputs``.

    The top level must be a mapping whose keys are all sections of a template, with no
    ``Resources`` key or an empty mapping there, and the document must show that it is a
    template: it has ``AWSTemplateFormatVersion``, or ``Parameters`` with an entry that
    is a mapping with a ``Type`` given as text. A document with only ``Description`` is
    not recognized. Neither is one whose ``Resources`` holds anything, even entries that
    cannot be read: that is a template with resources that were not analyzed, not a
    template without any.
    """
    if not isinstance(data, dict):
        return False
    # Resources is the one section that must hold nothing; it is checked on its own
    if not all(key == "Resources" or key in _CFN_TEMPLATE_SECTIONS for key in data):
        return False
    resources = data.get("Resources")
    if "Resources" in data and not (isinstance(resources, dict) and not resources):
        return False
    if "AWSTemplateFormatVersion" in data:
        return True
    parameters = data.get("Parameters")
    return isinstance(parameters, dict) and any(
        isinstance(entry, dict) and isinstance(entry.get("Type"), str)
        for entry in parameters.values()
    )


def _text_looks_like_cloudformation(path: Path, content: str) -> bool:
    if "AWSTemplateFormatVersion" in content:
        return True
    return _has_key(path, content, "Resources") and _CFN_TYPE_VALUE_RE.search(content) is not None


def _has_cloudformation_resources(resources: Any) -> bool:
    """True when ``resources`` can only be the Resources section of a template.

    ``cdk synth`` can print a template with no top-level key but Resources. It is still
    a template when every entry is a mapping whose Type is a CloudFormation resource
    type and at least one Type has the Org::Service::Resource shape. No other supported
    format has a top-level Resources map of this kind.
    """
    if not isinstance(resources, dict) or not resources:
        return False
    types = [entry.get("Type") if isinstance(entry, dict) else None for entry in resources.values()]
    if not all(
        isinstance(t, str) and (_CFN_TYPE_RE.fullmatch(t) or _CFN_CUSTOM_TYPE_RE.fullmatch(t))
        for t in types
    ):
        return False
    return any(isinstance(t, str) and _CFN_TYPE_RE.fullmatch(t) for t in types)


def _detect_terraform_hcl(path: Path, content: str, data: Any) -> bool:
    return path.suffix == ".tf"


def _factory_terraform_plan() -> BaseParser:
    from threatcode.parsers.terraform_plan import TerraformPlanParser

    return TerraformPlanParser()


def _factory_cloudformation() -> BaseParser:
    from threatcode.parsers.cloudformation import CloudFormationParser

    return CloudFormationParser()


def _factory_terraform_hcl() -> BaseParser:
    from threatcode.parsers.terraform_hcl import TerraformHCLParser

    return TerraformHCLParser()


def _detect_terraform_state(path: Path, content: str, data: Any) -> bool:
    from threatcode.parsers.terraform_state import terraform_state_kind

    # Terraform writes state as JSON only, so a YAML file is never state
    if path.suffix != ".json" and not _is_terraform_state_name(path):
        return False
    return terraform_state_kind(data) is not None


def _text_looks_like_terraform_state(path: Path, content: str) -> bool:
    if path.suffix != ".json":
        return False
    return _has_json_key(content, "lineage") and _has_json_key(content, "serial")


def _factory_terraform_state() -> BaseParser:
    from threatcode.parsers.terraform_state import TerraformStateParser

    return TerraformStateParser()


def _detect_agentcore_snapshot(path: Path, content: str, data: Any) -> bool:
    from threatcode.agentcore.collector.snapshot import FORMAT

    return isinstance(data, dict) and data.get("format") == FORMAT


def _text_looks_like_agentcore_snapshot(path: Path, content: str) -> bool:
    from threatcode.agentcore.collector.snapshot import FORMAT

    return re.search(rf'"format"\s*:\s*"{re.escape(FORMAT)}"', content) is not None


def _factory_agentcore_snapshot() -> BaseParser:
    from threatcode.parsers.agentcore_snapshot import AgentCoreSnapshotParser

    return AgentCoreSnapshotParser()


# How much of a file over MAX_INPUT_SIZE_BYTES is read to tell whether it is a snapshot
_SNAPSHOT_HEAD_BYTES = 4096


def _begins_as_a_snapshot(path: Path) -> bool:
    """Whether a file begins as the collector writes a snapshot: an object whose first
    key is the snapshot's format (``collector.snapshot.dump_snapshot``). Only its head is
    read, so that no other large file is read at all."""
    from threatcode.agentcore.collector.snapshot import FORMAT

    with path.open("rb") as handle:
        head = handle.read(_SNAPSHOT_HEAD_BYTES)
    pattern = rb'\A(?:\xef\xbb\xbf)?\s*\{\s*"format"\s*:\s*"' + re.escape(FORMAT.encode()) + rb'"'
    return re.match(pattern, head) is not None


def _parse_large_snapshot(path: Path, file_size: int) -> ParsedOutput:
    """A snapshot over MAX_INPUT_SIZE_BYTES: the collector writes one up to its own limit,
    ``collector.snapshot.MAX_SNAPSHOT_BYTES``, and a scan reads every one it writes
    (review V4b, J-2). Only the snapshot's parser reads it, from the bytes of the file,
    and no loader here builds a tree of it first; a byte order mark is dropped as for
    any other input."""
    from threatcode.agentcore.collector.snapshot import beyond_the_limit

    beyond = beyond_the_limit(file_size)
    if beyond is not None:
        raise ParseError(f"Input file {path.name} is {beyond}.")
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    parsed: ParsedOutput = _factory_agentcore_snapshot().parse(raw, source_path=str(path))
    return parsed


# A snapshot names its format in a key no other input has; checked first, and given the
# text of the file, which its own loader reads
register_parser(
    name="agentcore_snapshot",
    detector=_detect_agentcore_snapshot,
    factory=_factory_agentcore_snapshot,
    extensions=frozenset({".json"}),
    priority=4,
    text_detector=_text_looks_like_agentcore_snapshot,
    raw=True,
)

# Checked before the plan detector, which would otherwise claim the output of
# `terraform show -json` for a state by its format_version key
register_parser(
    name="terraform_state",
    detector=_detect_terraform_state,
    factory=_factory_terraform_state,
    extensions=frozenset(),  # No extension filter: terraform.tfstate is not a .json name
    priority=9,
    text_detector=_text_looks_like_terraform_state,
)

register_parser(
    name="terraform_plan",
    detector=_detect_terraform_plan,
    factory=_factory_terraform_plan,
    extensions=frozenset({".json"}),
    priority=10,
    text_detector=_text_looks_like_terraform_plan,
)

register_parser(
    name="cloudformation",
    detector=_detect_cloudformation,
    factory=_factory_cloudformation,
    extensions=frozenset({".json", ".yml", ".yaml"}),
    priority=20,
    text_detector=_text_looks_like_cloudformation,
)

register_parser(
    name="terraform_hcl",
    detector=_detect_terraform_hcl,
    factory=_factory_terraform_hcl,
    extensions=frozenset({".tf"}),
    priority=30,
)


def _detect_dockerfile(path: Path, content: str, data: Any) -> bool:
    name = path.name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def _factory_dockerfile() -> BaseParser:
    from threatcode.parsers.dockerfile import DockerfileParser

    return DockerfileParser()


register_parser(
    name="dockerfile",
    detector=_detect_dockerfile,
    factory=_factory_dockerfile,
    extensions=frozenset(),  # No extension filter — uses filename detection
    priority=25,
)


def _is_kubernetes_doc(doc: Any) -> bool:
    # Must have apiVersion and kind, and NOT be a CloudFormation template
    return (
        isinstance(doc, dict)
        and "apiVersion" in doc
        and "kind" in doc
        and "AWSTemplateFormatVersion" not in doc
        and "Resources" not in doc
    )


def _detect_kubernetes(path: Path, content: str, data: Any) -> bool:
    if isinstance(data, list):
        # A multi-document file: every document must be a Kubernetes object
        return bool(data) and all(_is_kubernetes_doc(doc) for doc in data)
    return _is_kubernetes_doc(data)


def _text_looks_like_kubernetes(path: Path, content: str) -> bool:
    return _has_key(path, content, "apiVersion") and _has_key(path, content, "kind")


def _factory_kubernetes() -> BaseParser:
    from threatcode.parsers.kubernetes import KubernetesParser

    return KubernetesParser()


register_parser(
    name="kubernetes",
    detector=_detect_kubernetes,
    factory=_factory_kubernetes,
    extensions=frozenset({".yml", ".yaml"}),
    priority=22,
    text_detector=_text_looks_like_kubernetes,
)


def _detect_helm_chart(path: Path, content: str, data: Any) -> bool:
    if path.name == "Chart.yaml" and isinstance(data, dict):
        return "apiVersion" in data and ("name" in data or "version" in data)
    return False


def _text_looks_like_helm_chart(path: Path, content: str) -> bool:
    return path.name == "Chart.yaml"


def _factory_helm() -> BaseParser:
    from threatcode.parsers.helm import HelmParser

    return HelmParser()


register_parser(
    name="helm",
    detector=_detect_helm_chart,
    factory=_factory_helm,
    extensions=frozenset({".yaml", ".yml"}),
    priority=8,
    text_detector=_text_looks_like_helm_chart,
)


def _detect_lockfile(path: Path, content: str, data: Any) -> bool:
    from threatcode.constants import LOCKFILE_NAMES

    return path.name in LOCKFILE_NAMES


def _factory_lockfile() -> BaseParser:
    from threatcode.parsers.lockfile import LockfileParser

    return LockfileParser()


register_parser(
    name="lockfile",
    detector=_detect_lockfile,
    factory=_factory_lockfile,
    extensions=frozenset(),
    priority=5,
    # A lockfile is known by its name, whether or not it loads
    text_detector=lambda path, content: _detect_lockfile(path, content, None),
)


def _detect_mcp_config(path: Path, content: str, data: Any) -> bool:
    from threatcode.parsers.mcp_config import is_mcp_config

    return is_mcp_config(path, data)


def _text_looks_like_mcp_config(path: Path, content: str) -> bool:
    from threatcode.parsers.mcp_config import MCP_CONFIG_FILENAMES

    return path.name in MCP_CONFIG_FILENAMES or _has_json_key(content, "mcpServers")


def _factory_mcp_config() -> BaseParser:
    from threatcode.parsers.mcp_config import MCPConfigParser

    return MCPConfigParser()


register_parser(
    name="mcp_config",
    detector=_detect_mcp_config,
    factory=_factory_mcp_config,
    extensions=frozenset({".json"}),
    priority=15,
    text_detector=_text_looks_like_mcp_config,
)

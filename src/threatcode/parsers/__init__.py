"""Parser auto-detection and dispatch via pluggable registry."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from threatcode.exceptions import ParseError, UnsupportedFormatError
from threatcode.parsers.loading import load_yaml_documents, node_budget, to_plain_tree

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


_REGISTRY: list[ParserEntry] = []


def register_parser(
    name: str,
    detector: Callable[[Path, str, Any | None], bool],
    factory: Callable[[], BaseParser],
    extensions: frozenset[str] | set[str] | None = None,
    priority: int = 100,
) -> None:
    """Register a custom parser.

    Args:
        name: Human-readable parser name.
        detector: Function(path, content, parsed_data) → bool. Called to check if this
            parser handles the given file. `parsed_data` is the JSON/YAML-parsed dict
            if available, else None.
        factory: Callable that returns a BaseParser instance.
        extensions: File extensions this parser handles (e.g., {".yaml", ".yml"}).
        priority: Lower number = checked first. Built-in parsers use 10-30.
    """
    entry = ParserEntry(
        name=name,
        detector=detector,
        factory=factory,
        extensions=frozenset(extensions or set()),
        priority=priority,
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
        raise ParseError(
            f"Input file {path.name} is {file_size / 1024 / 1024:.1f} MB, "
            f"exceeding the {MAX_INPUT_SIZE_BYTES // 1024 // 1024} MB limit."
        )

    content = path.read_text(encoding="utf-8")

    # Pre-parse structured data if possible
    parsed_data = _load_structured(path, content)

    # Check registered parsers in priority order
    failures: list[str] = []
    for entry in _REGISTRY:
        if entry.extensions and path.suffix not in entry.extensions:
            continue
        try:
            if not entry.detector(path, content, parsed_data):
                continue
        except Exception as exc:
            logger.debug("Detector '%s' failed for %s: %s", entry.name, path.name, exc)
            continue
        try:
            parser = entry.factory()
            if hasattr(parser, "parse_file") and parsed_data is None:
                return parser.parse_file(path)  # type: ignore[no-any-return]
            data = parsed_data if parsed_data is not None else content
            return parser.parse(data, source_path=str(path))
        except (ParseError, UnsupportedFormatError):
            raise
        except Exception as exc:
            # Another parser may still claim the file; if none does, this is the error
            logger.debug("Parser '%s' failed for %s: %s", entry.name, path.name, exc)
            failures.append(f"{entry.name} ({type(exc).__name__}: {exc})")

    if failures:
        raise ParseError(
            f"{path.name} was recognized but could not be parsed: {'; '.join(failures)}"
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
            docs = load_yaml_documents(content)
            data = docs[0] if len(docs) == 1 else (docs or None)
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


def _load_json(path: Path, content: str) -> Any:
    try:
        return json.loads(content)
    except RecursionError as e:
        raise ParseError("JSON input is nested too deeply to load") from e
    except ValueError as e:
        # json.JSONDecodeError, or an integer literal too long for Python to convert
        data = _parse_jsonc_mcp_config(path, content)
        if data is None:
            raise UnsupportedFormatError(f"Invalid JSON: {e}") from e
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
    """Raise ParseError when a recognized input holds no resources.

    A scan of such an input has nothing to report, and "no threats" for a file that was
    never analyzed reads like a clean result. A file scanned on its own is therefore an
    error. ``threatcode fs`` does not call this: in a directory walk, files without
    resources (a ``variables.tf``, an MCP config with no servers) are normal.
    """
    if parsed.resources:
        return
    label = _FORMAT_LABELS.get(parsed.format_type) or f"'{parsed.format_type}' input"
    raise ParseError(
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


def _detect_terraform_plan(path: Path, content: str, data: Any) -> bool:
    return (
        path.suffix == ".json"
        and isinstance(data, dict)
        and ("planned_values" in data or "format_version" in data)
    )


# A CloudFormation resource type: Org::Service::Resource, optionally a registry module
# (Org::Service::Resource::MODULE), or a custom resource (Custom::Name).
_CFN_TYPE_RE = re.compile(r"[A-Za-z0-9]+::[A-Za-z0-9]+::[A-Za-z0-9]+(::MODULE)?")
_CFN_CUSTOM_TYPE_RE = re.compile(r"Custom::[A-Za-z0-9_@-]+")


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

    return terraform_state_kind(data) is not None


def _factory_terraform_state() -> BaseParser:
    from threatcode.parsers.terraform_state import TerraformStateParser

    return TerraformStateParser()


# Checked before the plan detector, which would otherwise claim the output of
# `terraform show -json` for a state by its format_version key
register_parser(
    name="terraform_state",
    detector=_detect_terraform_state,
    factory=_factory_terraform_state,
    extensions=frozenset(),  # No extension filter: terraform.tfstate is not a .json name
    priority=9,
)

register_parser(
    name="terraform_plan",
    detector=_detect_terraform_plan,
    factory=_factory_terraform_plan,
    extensions=frozenset({".json"}),
    priority=10,
)

register_parser(
    name="cloudformation",
    detector=_detect_cloudformation,
    factory=_factory_cloudformation,
    extensions=frozenset({".json", ".yml", ".yaml"}),
    priority=20,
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


def _factory_kubernetes() -> BaseParser:
    from threatcode.parsers.kubernetes import KubernetesParser

    return KubernetesParser()


register_parser(
    name="kubernetes",
    detector=_detect_kubernetes,
    factory=_factory_kubernetes,
    extensions=frozenset({".yml", ".yaml"}),
    priority=22,
)


def _detect_helm_chart(path: Path, content: str, data: Any) -> bool:
    if path.name == "Chart.yaml" and isinstance(data, dict):
        return "apiVersion" in data and ("name" in data or "version" in data)
    return False


def _factory_helm() -> BaseParser:
    from threatcode.parsers.helm import HelmParser

    return HelmParser()


register_parser(
    name="helm",
    detector=_detect_helm_chart,
    factory=_factory_helm,
    extensions=frozenset({".yaml", ".yml"}),
    priority=8,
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
)


def _detect_mcp_config(path: Path, content: str, data: Any) -> bool:
    from threatcode.parsers.mcp_config import is_mcp_config

    return is_mcp_config(path, data)


def _factory_mcp_config() -> BaseParser:
    from threatcode.parsers.mcp_config import MCPConfigParser

    return MCPConfigParser()


register_parser(
    name="mcp_config",
    detector=_detect_mcp_config,
    factory=_factory_mcp_config,
    extensions=frozenset({".json"}),
    priority=15,
)

"""Filesystem scanner — walk a directory tree and run all selected scanners."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Final

from threatcode.constants import LOCKFILE_NAMES
from threatcode.exceptions import MalformedInputError, ThreatCodeError, UnsupportedFormatError
from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)

logger = logging.getLogger(__name__)

# -- What leaves a scan incomplete -------------------------------------------------------------
#
# A report lists what was not evaluated (``ThreatReport.not_evaluable``), and each entry
# has a reason. The reasons fall into two classes, and only the first makes a scan
# incomplete, which is what the exit code 3 of ``scan``, ``fs`` and ``repo`` says:
#
# 1. The input holds the resource or the role, and ThreatCode could not analyze it: its
#    properties cannot be read, a budget ran out, the analysis failed on it. Correcting
#    the input, or ThreatCode, closes the gap, and until then "no finding" says nothing.
# 2. The answer lies outside the input or beyond static analysis: a role or a policy the
#    input only names, a document that is computed when the plan is applied, what a
#    transform writes. No scan of this input can close the gap. It is reported (an info
#    finding per role, the blast radius, the summary line) and never ends the scan with
#    code 3: a pipeline that fails on it could not be made to pass.
#
# Every reason is in exactly one of the two sets. A reason that is in neither, because it
# was added later, counts as the first class until someone decides: an unexplained gap
# must not read as a complete scan.
#
# The two sets belong on ``NotEvaluableReason`` itself (models/report.py, which this
# stream does not own); until they move there, ``leaves_scan_incomplete`` is the one
# function everything else asks.
INPUT_NOT_ANALYZED: Final[frozenset[NotEvaluableReason]] = frozenset(
    {
        NotEvaluableReason.PROPERTIES_UNREADABLE,
        NotEvaluableReason.RESOLUTION_TRUNCATED,
        NotEvaluableReason.NORMALIZATION_FAILED,
        NotEvaluableReason.EVALUATION_LIMIT,
        NotEvaluableReason.ANALYSIS_ERROR,
    }
)
OUTSIDE_THE_INPUT: Final[frozenset[NotEvaluableReason]] = frozenset(
    {
        NotEvaluableReason.REWRITTEN_BY_TRANSFORM,
        NotEvaluableReason.ROLE_NOT_IN_INPUT,
        NotEvaluableReason.ROLE_REFERENCE_UNKNOWN,
        NotEvaluableReason.POLICY_OPAQUE,
        NotEvaluableReason.TRUST_POLICY_OPAQUE,
        NotEvaluableReason.BOUNDARY_OPAQUE,
        NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED,
        NotEvaluableReason.MANAGED_POLICY_UNKNOWN,
        NotEvaluableReason.ATTACHMENT_UNRESOLVED,
    }
)

# The rule id of the engine's finding for a resource no rule could be evaluated on
# (``threatcode.engine.hybrid.NOT_EVALUABLE_RULE_ID``, which is not imported here
# because the engine is loaded only when a scan runs)
_RESOURCE_NOT_EVALUABLE_RULE_ID: Final = "RESOURCE_NOT_EVALUABLE"


def leaves_scan_incomplete(entry: NotEvaluable) -> bool:
    """Whether an entry of ``ThreatReport.not_evaluable`` makes the scan incomplete.

    True for the first class of reasons above (the input is present and could not be
    analyzed) and for a reason neither set lists; False for the second class (the answer
    lies outside the input or beyond static analysis).
    """
    return entry.reason not in OUTSIDE_THE_INPUT


def unanalyzed(entries: Iterable[NotEvaluable]) -> list[NotEvaluable]:
    """The entries that make a scan incomplete, in the order given."""
    return [entry for entry in entries if leaves_scan_incomplete(entry)]


def list_not_evaluable_resources(report: ThreatReport) -> None:
    """List in ``report.not_evaluable`` each resource the report holds a finding for.

    The engine reports a resource no rule could be evaluated on as a finding of severity
    info (``RESOURCE_NOT_EVALUABLE``). A severity filter drops that finding, so the exit
    code cannot rest on it; it rests on ``ThreatReport.not_evaluable``, which no filter
    touches. This puts each such resource on that list, once, unless the list already
    names the resource: the engine is to fill the list itself (the access analysis
    stream adds that), and from then on this adds nothing.

    The engine raises the finding for one cause today, properties that are not a
    mapping, and that is the reason every entry made here gets. It is a reason that
    leaves the scan incomplete, so a cause the engine adds later is not passed over.

    Call it on the report as the engine returned it, before any filter.
    """
    listed = {
        entry.address for entry in report.not_evaluable if entry.kind is NotEvaluableKind.RESOURCE
    }
    added: list[NotEvaluable] = []
    for threat in report.threats:
        address = threat.resource_address
        if threat.rule_id != _RESOURCE_NOT_EVALUABLE_RULE_ID or address in listed:
            continue
        listed.add(address)
        detail = threat.metadata.get("detail")
        added.append(
            NotEvaluable(
                address=address,
                kind=NotEvaluableKind.RESOURCE,
                reason=NotEvaluableReason.PROPERTIES_UNREADABLE,
                detail=detail if isinstance(detail, str) else "",
            )
        )
    if added:
        report.not_evaluable = sorted(
            [*report.not_evaluable, *added],
            key=lambda entry: (entry.address, entry.kind.value, entry.reason.value),
        )


# Directories to always skip
_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "vendor",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "venv",
        ".terraform",
        "dist",
        "build",
        ".eggs",
    }
)

# Max file size for IaC/lockfile parsing (50 MB matches existing parser limit)
_MAX_FILE_SIZE = 50 * 1024 * 1024

# IaC file patterns
_IAC_EXTENSIONS: frozenset[str] = frozenset({".tf", ".json", ".yml", ".yaml"})

# Dot-directories where MCP clients keep a project-level mcp.json (Cursor, VS Code).
# The walk prunes every dot-directory, so these files are collected explicitly.
_MCP_CONFIG_DIRS: tuple[str, ...] = (".cursor", ".vscode")

# The file that makes a directory a Helm chart
_HELM_CHART_FILE = "Chart.yaml"

# Dockerfile name patterns
_DOCKERFILE_NAMES: frozenset[str] = frozenset({"Dockerfile", "dockerfile"})

# Longest error text kept for a file that could not be analyzed
_MAX_ERROR_LENGTH = 500


def _is_dockerfile(name: str) -> bool:
    """Check if a filename is a Dockerfile variant."""
    lower = name.lower()
    return lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile")


def _is_iac_candidate(path: Path) -> bool:
    """Check if a file might be an IaC file worth scanning."""
    if path.suffix in _IAC_EXTENSIONS:
        return True
    if _is_dockerfile(path.name):
        return True
    return False


def scan_filesystem(
    target: str | Path,
    *,
    scanners: tuple[str, ...] = ("vuln", "secret", "misconfig", "license"),
    ignore_unfixed: bool = False,
    min_severity: str = "info",
    no_llm: bool = True,
    config_path: str | Path | None = None,
    extra_rule_paths: list[str | Path] | None = None,
    skip_dirs: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Scan a filesystem directory for vulnerabilities, secrets, misconfigs, and licenses.

    Walks the directory tree, discovers lockfiles, IaC files, Dockerfiles,
    and K8s manifests, then runs the selected scanners against them.

    Args:
        target: Directory path to scan.
        scanners: Scanner types to run.
        ignore_unfixed: Skip vulnerabilities without a fix.
        min_severity: Minimum severity to include.
        no_llm: Disable LLM analysis for misconfig scanner.
        config_path: Path to .threatcode.yml config file.
        extra_rule_paths: Additional rule files for misconfig scanner.
        skip_dirs: Additional directory names to skip.

    Returns:
        Dict with per-scanner results and file discovery metadata.
    """
    target = Path(target).resolve()
    if not target.is_dir():
        raise ThreatCodeError(f"Target is not a directory: {target}")

    dirs_to_skip = _SKIP_DIRS | (skip_dirs or frozenset())

    # Phase 1: discover files
    lockfiles: list[Path] = []
    iac_files: list[Path] = []
    helm_charts: list[Path] = []
    all_files: list[Path] = []

    for root, dirs, filenames in os.walk(target):
        root_path = Path(root)
        # os.walk lists a directory in whatever order the file system returns it.
        # Sorted, the same tree gives the same output on every machine.
        filenames.sort()

        # Collect project-level MCP configs before the dot-directories are pruned
        mcp_configs = [
            root_path / d / "mcp.json"
            for d in _MCP_CONFIG_DIRS
            if d in dirs and d not in dirs_to_skip and (root_path / d / "mcp.json").is_file()
        ]

        # Prune skip directories; the walk descends in the order this leaves them in
        dirs[:] = sorted(d for d in dirs if d not in dirs_to_skip and not d.startswith("."))

        for fpath in [*(root_path / f for f in filenames), *mcp_configs]:
            fname = fpath.name

            try:
                if fpath.stat().st_size > _MAX_FILE_SIZE:
                    continue
            except OSError:
                continue

            all_files.append(fpath)

            if fname in LOCKFILE_NAMES:
                lockfiles.append(fpath)
            elif fname == _HELM_CHART_FILE:
                helm_charts.append(fpath)
            elif _is_iac_candidate(fpath):
                iac_files.append(fpath)

    logger.info(
        "Discovered %d files (%d lockfiles, %d IaC candidates, %d Helm charts) in %s",
        len(all_files),
        len(lockfiles),
        len(iac_files),
        len(helm_charts),
        target,
    )

    result: dict[str, Any] = {
        "target": str(target),
        "scanners": list(scanners),
        "files_scanned": len(all_files),
        "lockfiles_found": len(lockfiles),
        "iac_files_found": len(iac_files),
        "helm_charts_found": len(helm_charts),
    }

    has_issues = False

    # Phase 2: run vuln scanner on lockfiles
    if "vuln" in scanners:
        result["vuln"] = _scan_vulns(lockfiles, ignore_unfixed=ignore_unfixed)
        if result["vuln"].get("total_vulnerabilities", 0) > 0:
            has_issues = True

    # Phase 3: run secret scanner on entire directory
    if "secret" in scanners:
        result["secret"] = _scan_secrets(target)
        if result["secret"].get("total_secrets", 0) > 0:
            has_issues = True

    # Phase 4: run misconfig scanner on IaC files (including rendered Helm charts)
    misconfig_files = list(iac_files)
    for chart_yaml in helm_charts:
        misconfig_files.append(chart_yaml)
    if "misconfig" in scanners:
        result["misconfig"] = _scan_misconfigs(
            misconfig_files,
            no_llm=no_llm,
            min_severity=min_severity,
            config_path=config_path,
            extra_rule_paths=extra_rule_paths,
        )
        if result["misconfig"].get("total_threats", 0) > 0:
            has_issues = True

    # Phase 5: run license scanner on lockfiles
    if "license" in scanners:
        result["license"] = _scan_licenses(lockfiles)
        if result["license"].get("total_issues", 0) > 0:
            has_issues = True

    result["has_issues"] = has_issues
    return result


def _scan_vulns(lockfiles: list[Path], *, ignore_unfixed: bool = False) -> dict[str, Any]:
    """Scan lockfiles for known vulnerabilities.

    A lockfile that could not be loaded or scanned is listed under ``failed_files``
    with the error, like an IaC file the misconfig scanner could not analyze: its
    dependencies were not checked, so it must not pass for a lockfile without findings.
    """
    from threatcode.engine.vulns.db import VulnDB
    from threatcode.engine.vulns.scanner import VulnerabilityScanner
    from threatcode.parsers import detect_and_parse

    all_findings: list[dict[str, Any]] = []
    failed_files: list[dict[str, str]] = []
    total_deps = 0

    db = VulnDB()
    if not db.exists():
        # Without the database no lockfile is loaded, so none can fail
        return {
            "total_vulnerabilities": 0,
            "dependencies_scanned": 0,
            "lockfiles_failed": 0,
            "failed_files": failed_files,
            "findings": [],
            "warning": "Vulnerability database not found. Run 'threatcode db update' first.",
        }

    scanner = VulnerabilityScanner(db=db)

    for lockfile in lockfiles:
        try:
            parsed = detect_and_parse(lockfile)
            deps = [
                r.properties for r in parsed.resources if r.resource_type.startswith("dependency_")
            ]
            if not deps:
                continue

            total_deps += len(deps)
            findings = scanner.scan_dependencies(deps, ignore_unfixed=ignore_unfixed)
            for f in findings:
                d = f.to_dict()
                d["source_lockfile"] = str(lockfile)
                all_findings.append(d)
        except Exception as e:
            logger.info("Could not scan %s for vulnerabilities: %s", lockfile, e)
            failed_files.append(_failed_file(lockfile, e))

    return {
        "total_vulnerabilities": len(all_findings),
        "dependencies_scanned": total_deps,
        "lockfiles_scanned": len(lockfiles),
        "lockfiles_failed": len(failed_files),
        "failed_files": failed_files,
        "findings": all_findings,
    }


def _scan_secrets(target: Path) -> dict[str, Any]:
    """Scan directory for hardcoded secrets."""
    from threatcode.engine.secrets.scanner import SecretScanner

    scanner = SecretScanner()
    findings = scanner.scan(target)
    return {
        "total_secrets": len(findings),
        "findings": [f.to_dict() for f in findings],
    }


def _scan_misconfigs(
    iac_files: list[Path],
    *,
    no_llm: bool = True,
    min_severity: str = "info",
    config_path: str | Path | None = None,
    extra_rule_paths: list[str | Path] | None = None,
) -> dict[str, Any]:
    """Scan IaC files for misconfigurations.

    Every file in ``iac_files`` ends up in exactly one of three places:

    - analyzed: its resources are counted and its findings listed;
    - failed: listed under ``failed_files`` with the error. This is every file that was
      recognized as an input ThreatCode reads and then could not be analyzed, every
      file that could not be read at all, and every file that could not be loaded as
      YAML or JSON while its text looks like such an input (see
      ``MalformedInputError.looks_like``);
    - passed over: not an input ThreatCode reads. Every ``.json`` and ``.yml`` file in
      the tree is a candidate, and most of them are not IaC.

    One kind of file is decided by another file: a template of a Helm chart, which is
    usually not valid YAML by itself. It is analyzed by rendering its chart, so when it
    cannot be loaded it goes where its ``Chart.yaml`` went: nowhere of its own when the
    chart was analyzed or is listed as failed, and to the failed files when the chart
    was passed over, because then nothing looked at the template at all.

    An analyzed file can still hold a resource or a role that was not evaluated
    (``ThreatReport.not_evaluable``). Every such entry is listed under ``not_evaluable``,
    whatever ``min_severity`` is, with its ``source_file`` and with ``scan_incomplete``,
    which says whether it leaves the scan incomplete (``leaves_scan_incomplete``);
    ``resources_not_evaluable`` counts the entries that do.
    """
    from threatcode.config import load_config
    from threatcode.engine.hybrid import HybridEngine
    from threatcode.ir.graph import InfraGraph
    from threatcode.models.threat import Severity
    from threatcode.parsers import detect_and_parse

    cfg_path = Path(config_path) if config_path else None
    config = load_config(cfg_path)
    config.no_llm = no_llm

    extra = [Path(p) for p in (extra_rule_paths or [])]
    engine = HybridEngine(config=config, extra_rule_paths=extra)

    all_threats: list[dict[str, Any]] = []
    failed_files: list[dict[str, str]] = []
    not_evaluable: list[dict[str, Any]] = []
    not_evaluable_count = 0
    total_resources = 0
    # The templates directories of the charts that were rendered and analyzed, or are
    # listed as failed themselves
    covered_template_dirs: set[Path] = set()
    # Files that could not be loaded while their text looks like IaC, with the error
    unloadable: list[tuple[Path, str]] = []

    for iac_file in iac_files:
        try:
            parsed = detect_and_parse(iac_file)
            graph = InfraGraph.from_parsed(parsed)
            report = engine.analyze(graph, input_file=str(iac_file))
            # Before the filter: it drops the info findings this reads
            list_not_evaluable_resources(report)

            if min_severity != "info":
                try:
                    threshold = Severity(min_severity)
                    report.threats = report.filter_by_severity(threshold)
                except ValueError:
                    pass

            threats = [t.to_dict() for t in report.threats]
        except MalformedInputError as e:
            # The file could not be loaded, so no detector saw its content. It was not
            # analyzed; whether that matters depends on what its text looks like.
            if e.looks_like is None:
                logger.debug("Skipping %s for misconfig scan: %s", iac_file, e)
            else:
                # Decided after the loop, once it is known which charts were analyzed
                unloadable.append((iac_file, _describe_error(e)))
            continue
        except UnsupportedFormatError as e:
            # Not an input ThreatCode reads. Every .json and .yml file in the tree is a
            # candidate, and most of them are not IaC.
            logger.debug("Skipping %s for misconfig scan: %s", iac_file, e)
            continue
        except Exception as e:
            # A file that was recognized, or could not even be read, and then failed. It
            # was not analyzed, so it must not pass for a file without findings.
            logger.info("Could not analyze %s: %s", iac_file, e)
            failed_files.append({"source_file": str(iac_file), "error": _describe_error(e)})
            if iac_file.name == _HELM_CHART_FILE:
                covered_template_dirs.add(iac_file.parent / "templates")
            continue

        if parsed.format_type == "helm":
            covered_template_dirs.add(iac_file.parent / "templates")
        total_resources += report.scanned_resources
        for d in threats:
            d["source_file"] = str(iac_file)
            all_threats.append(d)
        for entry in report.not_evaluable:
            incomplete = leaves_scan_incomplete(entry)
            not_evaluable_count += incomplete
            not_evaluable.append(
                {**entry.to_dict(), "scan_incomplete": incomplete, "source_file": str(iac_file)}
            )

    for iac_file, error in unloadable:
        if iac_file.name == _HELM_CHART_FILE:
            # The chart itself could not be loaded; it stands for its templates
            covered_template_dirs.add(iac_file.parent / "templates")
    for iac_file, error in unloadable:
        if any(directory in iac_file.parents for directory in covered_template_dirs):
            logger.debug("Skipping %s, a template analyzed through its Helm chart", iac_file)
            continue
        logger.info("Could not load %s, which looks like IaC: %s", iac_file, error)
        failed_files.append({"source_file": str(iac_file), "error": error})

    failed_files.sort(key=lambda failure: failure["source_file"])

    return {
        "total_threats": len(all_threats),
        "resources_scanned": total_resources,
        "iac_files_scanned": len(iac_files),
        "iac_files_failed": len(failed_files),
        "failed_files": failed_files,
        "resources_not_evaluable": not_evaluable_count,
        "not_evaluable": not_evaluable,
        "findings": all_threats,
    }


def _failed_file(path: Path, error: Exception) -> dict[str, str]:
    """The ``failed_files`` entry of a lockfile that a scanner could not analyze.

    It has the shape of the entries the misconfig scanner lists for IaC files.
    """
    return {"source_file": str(path), "error": _describe_error(error)}


def _describe_error(error: Exception) -> str:
    """One line of bounded length that names an error: its type, then its message."""
    text = " ".join(f"{type(error).__name__}: {error}".split())
    if len(text) > _MAX_ERROR_LENGTH:
        text = text[: _MAX_ERROR_LENGTH - 3] + "..."
    return text


def _scan_licenses(lockfiles: list[Path]) -> dict[str, Any]:
    """Scan lockfiles for license compliance issues.

    A lockfile that could not be loaded or scanned is listed under ``failed_files``
    with the error, as ``_scan_vulns`` does.
    """
    from threatcode.engine.licenses.scanner import LicenseScanner
    from threatcode.parsers import detect_and_parse

    all_findings: list[dict[str, Any]] = []
    failed_files: list[dict[str, str]] = []
    total_deps = 0
    scanner = LicenseScanner()

    for lockfile in lockfiles:
        try:
            parsed = detect_and_parse(lockfile)
            deps = [
                r.properties for r in parsed.resources if r.resource_type.startswith("dependency_")
            ]
            if not deps:
                continue

            total_deps += len(deps)
            findings = scanner.scan_dependencies(deps)
            for f in findings:
                d = f.to_dict()
                d["source_lockfile"] = str(lockfile)
                all_findings.append(d)
        except Exception as e:
            logger.info("Could not scan %s for licenses: %s", lockfile, e)
            failed_files.append(_failed_file(lockfile, e))

    return {
        "total_issues": len(all_findings),
        "dependencies_scanned": total_deps,
        "lockfiles_failed": len(failed_files),
        "failed_files": failed_files,
        "findings": all_findings,
    }
